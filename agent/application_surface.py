"""Evidence-grounded application surface and input provenance.

Every target-facing input this module returns is derived from one of two
authorized evidence sources:

* the program's current in-scope asset record (which authorizes the asset's
  own root path and nothing more), and
* a response the campaign already acquired under an exact, approved
  operation (its same-origin links, GET forms, XHR references, JSON
  references, and the deterministic body-parameter extractors).

No value, path, parameter, workflow position or object identifier is
invented here.  Each derived item carries the evidence identity, the
extraction method, a confidence and the reason it is eligible for a
bounded follow-up.  When the evidence names nothing, the resolution is
empty and the caller must keep the capability blocked rather than issue a
placeholder request.

The durable record contains only sanitized endpoint identities (query
VALUES stripped) and parameter NAMES.  Raw bodies, query values, form
values, credentials and cookies never enter it.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

__all__ = [
    "SURFACE_SCHEMA_VERSION",
    "InputResolution",
    "SurfaceParameter",
    "SurfaceEndpoint",
    "ApplicationSurface",
    "capture_application_surface",
    "load_application_surfaces",
    "scope_surface",
    "resolve_capability_inputs",
    "resolution_to_selection_factor",
]

SURFACE_SCHEMA_VERSION = "bbh-application-surface-v1"

_STATIC_EXTENSIONS = frozenset({
    ".css", ".js", ".mjs", ".map", ".json", ".xml", ".txt", ".png",
    ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".otf", ".mp4", ".webm", ".pdf", ".zip", ".rss",
})

_PARAMETER_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}$")

_SECRETISH_NAMES = re.compile(
    r"(?i)^(?:csrf|xsrf|token|secret|password|passwd|session|sid|"
    r"authorization|api[_-]?key|access[_-]?token|id[_-]?token)$")

_REDACTED_FIELD = "<redacted-secret-field>"

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:token|secret|password|passwd|session|sid|auth|"
    r"api[_-]?key|access|refresh)(?:$|[_-])")


def _is_static_path(path: str) -> bool:
    last = path.rsplit("/", 1)[-1].lower()
    return any(last.endswith(ext) for ext in _STATIC_EXTENSIONS)


def _safe_parameter_name(name: str) -> str:
    candidate = str(name or "").strip()
    if not candidate or candidate == _REDACTED_FIELD:
        return ""
    if len(candidate) > 64 or not _PARAMETER_NAME_RE.match(candidate):
        return ""
    if candidate.count("[") != candidate.count("]") or \
            (candidate.count("[") + candidate.count("]")) > 4:
        return ""
    if _SECRETISH_NAMES.match(candidate):
        return ""
    return candidate


def _canonical_endpoint(url: str, *, asset: str) -> str:
    """A same-asset endpoint with query VALUES removed, or empty."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    if (parts.hostname or "").lower() != str(asset or "").lower():
        return ""
    if parts.username is not None or parts.password is not None:
        return ""
    if "\\" in str(url):
        return ""
    keys = []
    for part in parts.query.split("&"):
        name = unquote(part.split("=", 1)[0].strip())
        safe = _safe_parameter_name(name)
        if safe and safe not in keys:
            keys.append(safe)
    path = parts.path or "/"
    endpoint = "%s://%s%s" % (parts.scheme, parts.netloc, path)
    if keys:
        endpoint += "?" + "&".join(keys)
    return endpoint


def _path_of(url: str) -> str:
    try:
        return urlsplit(str(url or "")).path or "/"
    except ValueError:
        return "/"


def _query_keys(url: str) -> Tuple[str, ...]:
    try:
        query = urlsplit(str(url or "")).query
    except ValueError:
        return ()
    try:
        parsed = parse_qs(query, keep_blank_values=True)
    except ValueError:
        return ()
    out: List[str] = []
    for name in parsed:
        safe = _safe_parameter_name(name)
        if safe and safe not in out:
            out.append(safe)
    return tuple(out)


@dataclasses.dataclass(frozen=True)
class ExtractionProvenance:
    """Why one surface item is eligible for a bounded follow-up."""

    source_evidence: str
    extraction_method: str
    confidence: float
    eligibility_reason: str
    source_kind: str = "retained_response"
    source_url: str = ""
    request_id: str = ""
    authorization_id: str = ""
    capability_id: str = ""

    def __post_init__(self) -> None:
        if not self.source_evidence or not self.extraction_method:
            raise ValueError("provenance requires source evidence and method")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("provenance confidence outside [0,1]")
        if not self.eligibility_reason:
            raise ValueError("provenance requires an eligibility reason")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_evidence": self.source_evidence[:256],
            "extraction_method": self.extraction_method[:96],
            "confidence": round(float(self.confidence), 3),
            "eligibility_reason": self.eligibility_reason[:500],
            "source_kind": self.source_kind[:48],
            "source_url": self.source_url[:512],
            "request_id": self.request_id[:128],
            "authorization_id": self.authorization_id[:128],
            "capability_id": self.capability_id[:128],
        }


@dataclasses.dataclass(frozen=True)
class SurfaceParameter:
    name: str
    location: str
    provenance: ExtractionProvenance

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "location": self.location,
                "provenance": self.provenance.to_dict()}


@dataclasses.dataclass(frozen=True)
class SurfaceEndpoint:
    endpoint: str
    method: str
    kind: str
    parameters: Tuple[str, ...]
    provenance: ExtractionProvenance

    def to_dict(self) -> Dict[str, Any]:
        return {"endpoint": self.endpoint, "method": self.method,
                "kind": self.kind, "parameters": list(self.parameters),
                "provenance": self.provenance.to_dict()}

    @property
    def path(self) -> str:
        return _path_of(self.endpoint)


@dataclasses.dataclass(frozen=True)
class ApplicationSurface:
    asset: str
    program_id: str
    root_path: str
    endpoints: Tuple[SurfaceEndpoint, ...] = ()
    parameters: Tuple[SurfaceParameter, ...] = ()
    workflows: Tuple[Dict[str, Any], ...] = ()
    resources: Tuple[str, ...] = ()
    blocked_reasons: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SURFACE_SCHEMA_VERSION,
            "asset": self.asset,
            "program_id": self.program_id,
            "root_path": self.root_path,
            "endpoints": [e.to_dict() for e in self.endpoints],
            "parameters": [p.to_dict() for p in self.parameters],
            "workflows": [dict(w) for w in self.workflows],
            "resources": list(self.resources),
            "blocked_reasons": list(self.blocked_reasons),
        }

    def best_get_parameter(self) -> Optional[Tuple[str, str, ExtractionProvenance]]:
        """The highest-confidence (path, key) named by a GET surface."""
        candidates: List[Tuple[float, str, str, ExtractionProvenance]] = []
        for endpoint in self.endpoints:
            if endpoint.method.upper() not in ("GET", "HEAD"):
                continue
            if _is_static_path(endpoint.path):
                continue
            for key in endpoint.parameters:
                safe = _safe_parameter_name(key)
                if not safe or _SENSITIVE_KEY_RE.search(safe):
                    continue
                candidates.append((float(endpoint.provenance.confidence),
                                   endpoint.path, safe,
                                   endpoint.provenance))
        # A form's declared field names are application parameters even when
        # the action path itself had no query string.
        for workflow in self.workflows:
            if str(workflow.get("method", "")).upper() not in ("GET", "HEAD"):
                continue
            path = str(workflow.get("action_path", "") or "/")
            if _is_static_path(path):
                continue
            provenance_raw = workflow.get("provenance") or {}
            if not isinstance(provenance_raw, Mapping):
                continue
            try:
                provenance = ExtractionProvenance(
                    source_evidence=str(provenance_raw.get(
                        "source_evidence", "")),
                    extraction_method=str(provenance_raw.get(
                        "extraction_method", "browser_dom_form")),
                    confidence=float(provenance_raw.get("confidence", 0.9)),
                    eligibility_reason=str(provenance_raw.get(
                        "eligibility_reason", "")),
                    source_kind=str(provenance_raw.get(
                        "source_kind", "browser_journey")),
                    source_url=str(provenance_raw.get("source_url", "")),
                    request_id=str(provenance_raw.get("request_id", "")),
                    authorization_id=str(provenance_raw.get(
                        "authorization_id", "")),
                    capability_id=str(provenance_raw.get(
                        "capability_id", "")))
            except (TypeError, ValueError):
                continue
            for name in workflow.get("field_names") or ():
                safe = _safe_parameter_name(name)
                if not safe or _SENSITIVE_KEY_RE.search(safe):
                    continue
                candidates.append((float(provenance.confidence), path,
                                   safe, provenance))
        if not candidates:
            return None
        candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
        _confidence, path, key, provenance = candidates[0]
        return path, key, provenance

    def openapi_path(self) -> Optional[Tuple[str, ExtractionProvenance]]:
        for endpoint in sorted(
                self.endpoints,
                key=lambda e: (-float(e.provenance.confidence), e.path)):
            path = endpoint.path.lower()
            if ("openapi" in path or "swagger" in path) and \
                    endpoint.method.upper() in ("GET", "HEAD"):
                return endpoint.path, endpoint.provenance
        return None

    def best_link_endpoint(self) -> Optional[Tuple[str, ExtractionProvenance]]:
        """The most useful same-origin endpoint a response named.

        This is a navigation candidate, never a crawl: it is one endpoint the
        application itself linked to, and reading it still needs its own exact
        approval and provenance.
        """
        candidates: List[Tuple[int, int, float, str,
                               ExtractionProvenance]] = []
        for endpoint in self.endpoints:
            if endpoint.method.upper() not in ("GET", "HEAD"):
                continue
            if endpoint.kind not in ("html_link", "javascript_xhr_reference"):
                continue
            path = endpoint.path
            if path in ("", "/") or _is_static_path(path):
                continue
            lowered = path.lower()
            locale_bonus = 1 if lowered in (
                "/en/", "/en-gb/", "/en-us/", "/en-au/", "/en-ca/") else 0
            depth_bonus = 1 if lowered.strip("/").count("/") >= 1 else 0
            candidates.append((-locale_bonus, -depth_bonus,
                               -float(endpoint.provenance.confidence),
                               path, endpoint.provenance))
        if not candidates:
            return None
        candidates.sort(key=lambda item: (item[0], item[1], item[2],
                                          item[3]))
        _l, _d, _c, path, provenance = candidates[0]
        return path, provenance

    def form_workflow(self) -> Optional[Dict[str, Any]]:
        for workflow in sorted(
                self.workflows,
                key=lambda w: str(w.get("action_path", ""))):
            if workflow.get("method", "").upper() == "GET" and \
                    workflow.get("field_names"):
                return dict(workflow)
        return None

    def has_html_surface(self) -> bool:
        return any(endpoint.kind in ("html_link", "html_form")
                   for endpoint in self.endpoints)


@dataclasses.dataclass(frozen=True)
class InputResolution:
    inputs: Mapping[str, str]
    needed: Tuple[str, ...]
    provenance: Mapping[str, Any]
    capability_id: str

    @property
    def resolved(self) -> bool:
        return bool(self.inputs) and not self.needed


def scope_surface(asset: str, *, program_id: str = "") -> ApplicationSurface:
    """The only surface authorized without a response: the asset's own root.

    The scope record names the hostname (and, for a URL asset, its own path).
    It does not name a query parameter, an API endpoint, a workflow position
    or an object, so none of those are derivable here.
    """
    text = str(asset or "").strip()
    path = "/"
    host = text
    if "://" in text:
        parts = urlsplit(text)
        host = parts.hostname or ""
        path = parts.path or "/"
    if not host:
        return ApplicationSurface(asset="", program_id=program_id,
                                  root_path="/",
                                  blocked_reasons=("the asset record names no host",))
    provenance = ExtractionProvenance(
        source_evidence="program_scope_asset:%s" % host,
        extraction_method="program_scope_asset_record",
        confidence=1.0,
        eligibility_reason=("the asset is in the program's current published "
                            "in-scope URL assets; its own root path is the only "
                            "target this record authorizes"),
        source_kind="program_scope",
        source_url="%s://%s%s" % ("https", host, path),
        capability_id="controlled_public_surface_observation")
    endpoint = SurfaceEndpoint(
        endpoint="https://%s%s" % (host, path), method="GET",
        kind="asset_root", parameters=(), provenance=provenance)
    return ApplicationSurface(asset=host, program_id=program_id,
                              root_path=path, endpoints=(endpoint,),
                              resources=(path,))


def capture_application_surface(
        root: Path, *, asset: str, program_id: str, request_id: str,
        authorization_id: str, capability_id: str, target_url: str,
        structured: Any = None,
        discovered: Optional[Mapping[str, Any]] = None,
        status_code: int = 0,
) -> Optional[Dict[str, Any]]:
    """Persist the derived surface of one authorized response.

    ``structured`` is the existing bounded ``StructuredBodyObservations``
    (links, GET forms, XHR references; no raw body).  ``discovered`` is the
    existing body-parameter discovery summary.  Only sanitized names and
    same-origin paths are persisted.
    """
    if status_code and not 200 <= int(status_code) < 300:
        # An error, rate-limit or redirect surface names no application
        # behavior a follow-up may test.
        return None
    host = str(asset or "").strip().lower()
    if not host:
        return None
    endpoints: List[SurfaceEndpoint] = []
    parameters: List[SurfaceParameter] = []
    workflows: List[Dict[str, Any]] = []
    resources: List[str] = []

    def add_endpoint(url: str, method: str, kind: str,
                     confidence: float, reason: str,
                     field_names: Sequence[str] = ()) -> None:
        canonical = _canonical_endpoint(url, asset=host)
        if not canonical:
            return
        path = _path_of(canonical)
        if _is_static_path(path):
            return
        keys = list(_query_keys(canonical))
        for name in field_names:
            safe = _safe_parameter_name(name)
            if safe and safe not in keys:
                keys.append(safe)
        base_endpoint = canonical.split("?", 1)[0]
        if keys:
            canonical = base_endpoint + "?" + "&".join(keys)
        provenance = ExtractionProvenance(
            source_evidence="%s:%s" % (request_id, hashlib.sha256(
                canonical.encode("utf-8")).hexdigest()[:16]),
            extraction_method=kind,
            confidence=confidence,
            eligibility_reason=reason,
            source_url=canonical,
            request_id=request_id[:128],
            authorization_id=authorization_id[:128],
            capability_id=capability_id[:128])
        endpoint = SurfaceEndpoint(endpoint=canonical, method=method.upper(),
                                   kind=kind, parameters=tuple(keys),
                                   provenance=provenance)
        if not any(e.endpoint == canonical and e.method == endpoint.method
                   for e in endpoints):
            endpoints.append(endpoint)
        for key in keys:
            if not any(p.name == key and p.location == "query"
                       for p in parameters):
                parameters.append(SurfaceParameter(
                    name=key, location="query", provenance=provenance))
        if path not in resources:
            resources.append(path)

    # The authorized target itself is an observed endpoint: its path was
    # approved and its response is the evidence this pass reads.
    add_endpoint(target_url, "GET", "observed_target", 0.9,
                 ("the exact target of an authorized operation returned "
                  "a response that named the items below"))

    links = tuple(getattr(structured, "links", ()) or ()) if structured else ()
    for link in links:
        add_endpoint(getattr(link, "url", ""), "GET", "html_link", 0.8,
                     ("a same-origin link the application named in an "
                      "authorized response"))

    forms = tuple(getattr(structured, "forms", ()) or ()) if structured else ()
    for form in forms:
        action = str(getattr(form, "action_url", "") or target_url)
        method = str(getattr(form, "submit_method", "") or "GET").upper()
        fields = tuple(getattr(form, "field_names", ()) or ())
        add_endpoint(action, method, "html_form", 0.9,
                     ("a same-origin form action and field names the "
                      "application declared in an authorized response"),
                     field_names=fields)
        canonical = _canonical_endpoint(action, asset=host)
        if canonical:
            workflows.append({
                "action_path": _path_of(canonical),
                "action_endpoint": canonical,
                "method": method,
                "field_names": [n for n in (_safe_parameter_name(f)
                                            for f in fields) if n][:32],
                "provenance": ExtractionProvenance(
                    source_evidence="%s:form:%s" % (
                        request_id, hashlib.sha256(
                            canonical.encode("utf-8")).hexdigest()[:16]),
                    extraction_method="html_form",
                    confidence=0.9,
                    eligibility_reason=("the application declared this form "
                                        "action and these field names in an "
                                        "authorized response"),
                    source_url=canonical, request_id=request_id[:128],
                    authorization_id=authorization_id[:128],
                    capability_id=capability_id[:128]).to_dict()})

    xhr = tuple(getattr(structured, "xhr_references", ()) or ()) \
        if structured else ()
    for reference in xhr:
        add_endpoint(getattr(reference, "url", ""), "GET",
                     "javascript_xhr_reference", 0.7,
                     ("an XHR reference the application's own JavaScript "
                      "named in an authorized response"))

    if discovered:
        for parameter in discovered.get("parameters") or ():
            name = str(parameter.get("name", "")).strip()
            if str(parameter.get("location", "")) != "query":
                continue
            safe = _safe_parameter_name(name)
            if not safe:
                continue
            source_url = str(parameter.get("source_url", "")) or target_url
            add_endpoint(source_url, "GET",
                         "body_parameter:%s" % str(
                             parameter.get("extractor", ""))[:32], 0.6,
                         ("the deterministic body extractor named this "
                          "parameter as a query input on this endpoint"),
                         field_names=(safe,))

    if not endpoints:
        return None
    surface = ApplicationSurface(
        asset=host, program_id=str(program_id), root_path="/",
        endpoints=tuple(endpoints), parameters=tuple(parameters),
        workflows=tuple(workflows), resources=tuple(resources))
    record = surface.to_dict()
    record.update({
        "request_id": str(request_id)[:128],
        "authorization_id": str(authorization_id)[:128],
        "capability_id": str(capability_id)[:128],
        "target_url_digest": hashlib.sha256(
            str(target_url).encode("utf-8")).hexdigest(),
    })
    out_dir = Path(root) / "application_surfaces"
    digest = hashlib.sha256(json.dumps(
        {"asset": host, "request": request_id,
         "endpoints": sorted(e.endpoint for e in endpoints)},
        sort_keys=True).encode("utf-8")).hexdigest()
    path = out_dir / ("%s.json" % digest[:32])
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        fd, temp = tempfile.mkstemp(dir=str(out_dir), prefix=".surface-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(json.dumps(record, indent=2,
                                        sort_keys=True).encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
    except OSError:
        return None
    return {"record": str(path), "digest": digest,
            "endpoint_count": len(endpoints),
            "parameter_count": len(parameters),
            "schema_version": SURFACE_SCHEMA_VERSION,
            "surface": record}


def load_application_surfaces(*, data_dir: Path, program_id: str,
                              assets: Sequence[str]
                              ) -> Dict[str, List[Dict[str, Any]]]:
    """Every durable surface record for the program, per asset."""
    studio = Path(data_dir) / "campaign_studio"
    asset_set = {str(a).lower() for a in assets if str(a)}
    found: Dict[str, List[Dict[str, Any]]] = {}
    if not studio.is_dir():
        return found
    for path in sorted(studio.glob("*/application_surfaces/*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if str(record.get("program_id", "")) != str(program_id):
            continue
        asset = str(record.get("asset", "")).lower()
        if asset not in asset_set:
            continue
        record = dict(record)
        record.setdefault("record", str(path))
        found.setdefault(asset, []).append(record)
    for records in found.values():
        records.sort(key=lambda r: str(r.get("record", "")))
    return found


def _surface_from_record(asset: str, program_id: str,
                         records: Iterable[Mapping[str, Any]]
                         ) -> ApplicationSurface:
    base = scope_surface(asset, program_id=program_id)
    endpoints: List[SurfaceEndpoint] = list(base.endpoints)
    parameters: List[SurfaceParameter] = list(base.parameters)
    workflows: List[Dict[str, Any]] = list(base.workflows)
    resources: List[str] = list(base.resources)
    for record in records:
        for raw in record.get("endpoints") or ():
            if not isinstance(raw, Mapping):
                continue
            provenance_raw = raw.get("provenance")
            if not isinstance(provenance_raw, Mapping):
                continue
            try:
                provenance = ExtractionProvenance(
                    source_evidence=str(provenance_raw.get(
                        "source_evidence", "")),
                    extraction_method=str(provenance_raw.get(
                        "extraction_method", "")),
                    confidence=float(provenance_raw.get("confidence", 0) or 0),
                    eligibility_reason=str(provenance_raw.get(
                        "eligibility_reason", "")),
                    source_kind=str(provenance_raw.get(
                        "source_kind", "retained_response")),
                    source_url=str(provenance_raw.get("source_url", "")),
                    request_id=str(provenance_raw.get("request_id", "")),
                    authorization_id=str(provenance_raw.get(
                        "authorization_id", "")),
                    capability_id=str(provenance_raw.get(
                        "capability_id", "")))
            except (TypeError, ValueError):
                continue
            endpoint = str(raw.get("endpoint", ""))
            canonical = _canonical_endpoint(endpoint, asset=asset)
            if not canonical:
                continue
            if any(e.endpoint == canonical and e.method == str(
                    raw.get("method", "GET")).upper() for e in endpoints):
                continue
            endpoints.append(SurfaceEndpoint(
                endpoint=canonical,
                method=str(raw.get("method", "GET")).upper(),
                kind=str(raw.get("kind", "retained_response")),
                parameters=tuple(
                    n for n in (_safe_parameter_name(p)
                                for p in raw.get("parameters") or ()) if n),
                provenance=provenance))
        for raw in record.get("workflows") or ():
            if isinstance(raw, Mapping):
                workflows.append(dict(raw))
        for path in record.get("resources") or ():
            if isinstance(path, str) and path not in resources:
                resources.append(path)
    # Rebuild the parameter index from the endpoints, so a workflow field
    # cannot name a parameter the endpoint did not carry.
    seen = set()
    parameters = []
    for endpoint in endpoints:
        for key in endpoint.parameters:
            if (key, "query") in seen:
                continue
            seen.add((key, "query"))
            parameters.append(SurfaceParameter(
                name=key, location="query", provenance=endpoint.provenance))
    return ApplicationSurface(
        asset=asset, program_id=program_id, root_path=base.root_path,
        endpoints=tuple(endpoints), parameters=tuple(parameters),
        workflows=tuple(workflows), resources=tuple(resources),
        blocked_reasons=tuple(base.blocked_reasons))


def surface_from_records(asset: str, program_id: str,
                         records: Sequence[Mapping[str, Any]]
                         ) -> ApplicationSurface:
    """Rebuild one asset's surface from its durable records."""
    return _surface_from_record(asset, program_id, records)


def resolve_capability_inputs(capability_id: str, asset: str, *,
                              surface: Optional[ApplicationSurface] = None,
                              records: Optional[Sequence[Mapping[str, Any]]] = None,
                              principal_validated: bool = False,
                              ) -> InputResolution:
    """Resolve a capability's declared inputs from authorized evidence only.

    No placeholder or example is ever returned.  A capability whose inputs
    the evidence does not name resolves to ``needed`` and the caller must
    leave it blocked.
    """
    from agent.campaign_preparation import capability_option

    option = capability_option(capability_id)
    if option is None:
        return InputResolution({}, ("capability_unregistered",), {},
                               capability_id)
    if surface is None:
        surface = _surface_from_record(asset, "", records or ())
    declared = tuple(name for name, _prompt, _placeholder
                     in option.input_prompts)

    def resolution(inputs: Mapping[str, str],
                   provenance: Mapping[str, Any]) -> InputResolution:
        missing = tuple(n for n in declared
                        if not str(inputs.get(n, "")).strip())
        return InputResolution(inputs, missing, provenance, capability_id)

    if capability_id == "controlled_public_surface_observation":
        endpoint = next((e for e in surface.endpoints
                         if e.kind == "asset_root"), None)
        if endpoint is None:
            return resolution({}, {})
        return resolution(
            {"target_path": endpoint.path},
            {"surface_provenance": endpoint.provenance.to_dict(),
             "input_provenance": {
                 "target_path": endpoint.provenance.to_dict()}})

    if capability_id == "controlled_browser_discovery":
        endpoint = next((e for e in surface.endpoints
                         if e.kind == "asset_root"), None)
        if endpoint is None:
            return resolution({}, {})
        return resolution(
            {"target_path": endpoint.path,
             "max_network_requests": "30"},
            {"surface_provenance": endpoint.provenance.to_dict(),
             "input_provenance": {
                 "target_path": endpoint.provenance.to_dict(),
                 "max_network_requests": {
                     "extraction_method": "bounded_browser_policy",
                     "eligibility_reason": "a fixed, operator-approved "
                                           "journey bound; it is a budget, "
                                           "not an application value"}}})

    if capability_id == "controlled_public_endpoint_observation":
        found = surface.best_link_endpoint()
        if found is None:
            return resolution({}, {})
        path, provenance = found
        return resolution(
            {"target_path": path},
            {"surface_provenance": provenance.to_dict(),
             "input_provenance": {
                 "target_path": provenance.to_dict()},
             "source_endpoint": provenance.source_url or path})

    if capability_id in {
            "controlled_duplicate_parameter_observation",
            "controlled_evidence_parameter_observation",
            "controlled_duplicate_binding_differential",
            "controlled_reflection_context_observation"}:
        best = surface.best_get_parameter()
        if best is None:
            return resolution({}, {})
        path, key, provenance = best
        if capability_id == "controlled_reflection_context_observation":
            inputs = {"target_path": path, "query_key": key,
                      "marker_value": "bbhrefmarker"}
            value_provenance = ("a benign, self-describing marker; it is not "
                                "an application value")
        else:
            inputs = {"target_path": path, "query_key": key,
                      "first_value": "bbhdup-one",
                      "second_value": "bbhdup-two"}
            value_provenance = ("static benign duplicate-test values; they are "
                                "not application values and add no parameter")
        return resolution(inputs, {
            "surface_provenance": provenance.to_dict(),
            "input_provenance": {
                "target_path": provenance.to_dict(),
                "query_key": provenance.to_dict(),
                "first_value": {"extraction_method": "benign_test_constant",
                                "eligibility_reason": value_provenance},
                "second_value": {"extraction_method": "benign_test_constant",
                                 "eligibility_reason": value_provenance},
                "marker_value": {"extraction_method": "benign_test_constant",
                                 "eligibility_reason": value_provenance},
            }})

    if capability_id == "controlled_openapi_schema_observation":
        found = surface.openapi_path()
        if found is None:
            return resolution({}, {})
        path, provenance = found
        return resolution({"target_path": path}, {
            "surface_provenance": provenance.to_dict(),
            "input_provenance": {"target_path": provenance.to_dict()}})

    if capability_id == "controlled_workflow_state_observation":
        workflow = surface.form_workflow()
        if workflow is None:
            return resolution({}, {})
        path = str(workflow.get("action_path", ""))
        provenance = workflow.get("provenance") or {}
        if not path or not provenance:
            return resolution({}, {})
        return resolution(
            {"target_path": path, "workflow_position": "form:%s" % path},
            {"surface_provenance": provenance,
             "input_provenance": {
                 "target_path": provenance,
                 "workflow_position": {
                     "extraction_method": "observed_form_action",
                     "eligibility_reason": ("the workflow position is the "
                                            "form action the application "
                                            "declared, not a guessed step")}}})

    if capability_id in {
            "controlled_principal_object_observation",
            "controlled_principal_differential_observation",
            "controlled_authenticated_endpoint_observation"}:
        if not principal_validated:
            return resolution({}, {})
        best = surface.best_get_parameter()
        if best is None:
            return resolution({}, {})
        path, _key, provenance = best
        if capability_id == "controlled_authenticated_endpoint_observation":
            return resolution({"target_path": path}, {
                "surface_provenance": provenance.to_dict(),
                "input_provenance": {"target_path": provenance.to_dict()}})
        return resolution({}, {})

    return resolution({}, {})


def resolution_to_selection_factor(resolution: InputResolution) -> Dict[str, Any]:
    """The durable provenance a planned operation must carry."""
    provenance = dict(resolution.provenance or {})
    if not provenance:
        return {}
    return {
        "schema_version": SURFACE_SCHEMA_VERSION,
        "capability_id": resolution.capability_id,
        "inputs": dict(resolution.inputs),
        **provenance,
    }
