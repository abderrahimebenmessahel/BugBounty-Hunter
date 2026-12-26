"""Offline OpenAPI / Swagger acquisition into typed, provenance-bearing candidates.

The adapter reads a schema *document* that is already in hand (a local file or
an in-memory mapping) and produces ``AcquisitionBundle`` candidates.  It never
fetches the document, never follows a ``$ref`` off the document, never contacts
a server named in the document, and never assigns a value to a parameter.

What it publishes
-----------------

- every operation: path template, method, ``operationId``, declared parameters
  (location, required, schema type), request-body field names, security
  scheme *declarations*, response links, tags and servers;
- every parameter as its own candidate with provenance and an execution
  contract copied from its operation;
- documented operation *sequences*: an OpenAPI ``link`` is the document's own
  statement that response A names operation B, so the pair is emitted as a
  workflow candidate (never executed, never crawled);
- named resources: a schema component an operation references.

Execution semantics
-------------------

``GET``/``HEAD`` operations are ``read_only_query`` and are planner-ready under
a read-only approval.  Every other method is ``mutation`` and is refused with
``schema_advertises_write_operation`` — a documented write is a description,
not an authorization.  External references are recorded as refusals rather
than fetched.

Locale variants, trailing slashes, OpenAPI ``{param}`` templates and
identifier-shaped segments normalize to one dedupe key, so the same operation
declared twice cannot become two candidates.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from agent.acquisition_contracts import (
    AcquisitionBundle, AcquisitionCandidate, AcquisitionError, ApprovalScope,
    BlockerCode, ExecutionClass, evidence_provenance, execution_contract,
    normalize_route_template, safe_name, sanitize_target,
    semantic_publication)

__all__ = [
    "OPENAPI_SCHEMA_VERSION",
    "OpenAPIDocument",
    "OpenAPIDocumentError",
    "OpenAPIOperation",
    "OpenAPIParameter",
    "load_openapi_document",
    "openapi_to_bundle",
]

OPENAPI_SCHEMA_VERSION = "bbh-openapi-acquisition-v1"

_MAX_DOCUMENT_BYTES = 16_000_000
_MAX_NODES = 50_000
_MAX_REF_DEPTH = 16
_MAX_SCHEMA_FIELDS = 64
_MAX_SCHEMA_DEPTH = 4
_READ_METHODS = frozenset({"get", "head"})
_ALL_METHODS = ("get", "put", "post", "delete", "options", "head", "patch",
                "trace")
_SECRET_SCHEME_HINT = re.compile(
    r"(?i)(?:token|secret|password|passwd|session|auth|key|bearer|basic|"
    r"oauth|openid)")


class OpenAPIDocumentError(AcquisitionError):
    """The document is unreadable, unsupported or structurally invalid."""


@dataclasses.dataclass(frozen=True)
class OpenAPIParameter:
    name: str
    location: str
    required: bool
    schema_type: str
    style: str = ""
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "location": self.location,
            "required": bool(self.required),
            "schema_type": self.schema_type,
            "style": self.style,
            "description": self.description[:200],
        }


@dataclasses.dataclass(frozen=True)
class OpenAPIOperation:
    path_template: str
    method: str
    operation_id: str
    summary: str
    parameters: Tuple[OpenAPIParameter, ...] = ()
    request_body_fields: Tuple[str, ...] = ()
    request_body_media_types: Tuple[str, ...] = ()
    security: Tuple[str, ...] = ()
    links: Tuple[Mapping[str, Any], ...] = ()
    tags: Tuple[str, ...] = ()
    deprecated: bool = False
    servers: Tuple[str, ...] = ()
    resource_references: Tuple[str, ...] = ()

    @property
    def read_only(self) -> bool:
        return self.method.lower() in _READ_METHODS

    @property
    def execution_class(self) -> ExecutionClass:
        return ExecutionClass.READ_ONLY_QUERY if self.read_only \
            else ExecutionClass.WRITE_OPERATION

    @property
    def route_template(self) -> str:
        return normalize_route_template(self.path_template)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_template": self.path_template,
            "method": self.method.upper(),
            "operation_id": self.operation_id,
            "summary": self.summary[:300],
            "read_only": self.read_only,
            "execution_class": self.execution_class.value,
            "parameters": [p.to_dict() for p in self.parameters],
            "request_body_fields": list(self.request_body_fields),
            "request_body_media_types": list(self.request_body_media_types),
            "security": list(self.security),
            "links": [dict(link) for link in self.links],
            "tags": list(self.tags),
            "deprecated": bool(self.deprecated),
            "servers": list(self.servers),
            "resource_references": list(self.resource_references),
        }


@dataclasses.dataclass(frozen=True)
class OpenAPIDocument:
    document_version: str
    title: str
    api_version: str
    servers: Tuple[str, ...]
    security_schemes: Mapping[str, Mapping[str, Any]]
    global_security: Tuple[str, ...]
    operations: Tuple[OpenAPIOperation, ...]
    limitations: Tuple[str, ...]
    external_references: Tuple[str, ...]
    source_reference: str
    digest: str
    raw_node_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": OPENAPI_SCHEMA_VERSION,
            "document_version": self.document_version,
            "title": self.title,
            "api_version": self.api_version,
            "servers": list(self.servers),
            "security_schemes": {k: dict(v) for k, v in
                                 self.security_schemes.items()},
            "global_security": list(self.global_security),
            "operation_count": len(self.operations),
            "operations": [op.to_dict() for op in self.operations],
            "limitations": list(self.limitations),
            "external_references": list(self.external_references),
            "source_reference": self.source_reference,
            "digest": self.digest,
            "raw_node_count": int(self.raw_node_count),
            "requests_made": 0,
        }


# ---------------------------------------------------------------------------
# Loading and bounded local $ref resolution
# ---------------------------------------------------------------------------


def _count_nodes(value: Any, *, budget: int = _MAX_NODES) -> int:
    stack = [value]
    count = 0
    while stack and count <= budget:
        item = stack.pop()
        count += 1
        if isinstance(item, Mapping):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return count


def _read_source(source: Any) -> Tuple[Mapping[str, Any], str]:
    if isinstance(source, Mapping):
        document = dict(source)
        reference = "memory:document"
    elif isinstance(source, (str, Path)):
        path = Path(source)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise OpenAPIDocumentError(
                "unreadable document: %s" % type(exc).__name__) from None
        if len(raw) > _MAX_DOCUMENT_BYTES:
            raise OpenAPIDocumentError("document exceeds the size bound")
        reference = "file:///" + str(path).replace("\\", "/")[:400]
        text = raw.decode("utf-8", "replace")
        document = None
        try:
            document = json.loads(text)
        except (TypeError, ValueError):
            document = None
        if document is None:
            try:
                import yaml  # type: ignore
            except Exception:  # noqa: BLE001 - optional dependency
                raise OpenAPIDocumentError(
                    "the document is not JSON and no YAML parser is "
                    "available") from None
            try:
                document = yaml.safe_load(text)
            except Exception as exc:  # noqa: BLE001
                raise OpenAPIDocumentError(
                    "malformed YAML document: %s" % type(exc).__name__
                ) from None
    else:
        raise OpenAPIDocumentError("unsupported document source")
    if not isinstance(document, Mapping):
        raise OpenAPIDocumentError("the document root is not an object")
    nodes = _count_nodes(document)
    if nodes > _MAX_NODES:
        raise OpenAPIDocumentError(
            "the document exceeds the node bound (%d)" % nodes)
    return document, reference


class _Resolver:
    """Local ``#/...`` reference resolution with a depth and cycle guard."""

    def __init__(self, document: Mapping[str, Any]) -> None:
        self._document = document
        self.external: List[str] = []
        self.cyclic: List[str] = []

    def resolve(self, value: Any, *, depth: int = 0) -> Any:
        if depth > _MAX_REF_DEPTH:
            return value
        if isinstance(value, Mapping):
            ref = value.get("$ref")
            if isinstance(ref, str):
                if not ref.startswith("#/"):
                    if ref not in self.external:
                        self.external.append(ref[:300])
                    return {}
                target: Any = self._document
                for part in ref[2:].split("/"):
                    part = part.replace("~1", "/").replace("~0", "~")
                    if not isinstance(target, Mapping) or part not in target:
                        return {}
                    target = target[part]
                if id(target) in getattr(self, "_stack", ()):  # pragma: no cover
                    return {}
                stack = getattr(self, "_stack", set())
                self._stack = stack | {id(target)}
                try:
                    return self.resolve(target, depth=depth + 1)
                finally:
                    self._stack = stack
            return {str(k): self.resolve(v, depth=depth + 1)
                    for k, v in value.items()}
        if isinstance(value, list):
            return [self.resolve(item, depth=depth + 1) for item in value]
        return value


def _schema_field_names(schema: Any, *, depth: int = 0,
                        out: Optional[List[str]] = None) -> List[str]:
    if out is None:
        out = []
    if depth > _MAX_SCHEMA_DEPTH or len(out) >= _MAX_SCHEMA_FIELDS:
        return out
    if not isinstance(schema, Mapping):
        return out
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for name in properties:
            safe = safe_name(str(name))
            if safe and safe not in out:
                out.append(safe)
    for combinator in ("allOf", "oneOf", "anyOf"):
        branches = schema.get(combinator)
        if isinstance(branches, list):
            for branch in branches[:_MAX_SCHEMA_FIELDS]:
                _schema_field_names(branch, depth=depth + 1, out=out)
    items = schema.get("items")
    if isinstance(items, Mapping):
        _schema_field_names(items, depth=depth + 1, out=out)
    return out[:_MAX_SCHEMA_FIELDS]


def _security_names(raw: Any, resolver: _Resolver) -> Tuple[str, ...]:
    names: List[str] = []
    if isinstance(raw, list):
        for requirement in raw:
            if isinstance(requirement, Mapping):
                for name in requirement:
                    text = str(name)[:96]
                    if text and text not in names:
                        names.append(text)
    return tuple(names)


def _server_urls(document: Mapping[str, Any],
                 operation: Mapping[str, Any]) -> Tuple[str, ...]:
    candidates: List[str] = []
    raw_servers = operation.get("servers") or document.get("servers") or ()
    if isinstance(raw_servers, list):
        for server in raw_servers:
            if isinstance(server, Mapping):
                url = str(server.get("url", "") or "")
                if url:
                    candidates.append(url)
    if candidates:
        return tuple(candidates)
    # Swagger 2.0
    if "swagger" in document:
        host = str(document.get("host", "") or "")
        base = str(document.get("basePath", "") or "")
        schemes = document.get("schemes") or ["https"]
        if host:
            for scheme in schemes:
                candidates.append("%s://%s%s" % (
                    str(scheme).lower(), host, base))
    return tuple(candidates)


def _operation_links(operation: Mapping[str, Any],
                     resolver: _Resolver) -> Tuple[Mapping[str, Any], ...]:
    links: List[Mapping[str, Any]] = []
    responses = operation.get("responses")
    if isinstance(responses, Mapping):
        for status, response in responses.items():
            if not isinstance(response, Mapping):
                continue
            raw_links = response.get("links")
            if not isinstance(raw_links, Mapping):
                continue
            for name, link in raw_links.items():
                if not isinstance(link, Mapping):
                    continue
                links.append({
                    "name": str(name)[:96],
                    "response": str(status)[:8],
                    "operation_id": str(link.get("operationId", ""))[:128],
                    "operation_ref": str(link.get("operationRef", ""))[:256],
                })
                if len(links) >= 64:
                    return tuple(links)
    return tuple(links)


def _request_body(operation: Mapping[str, Any], resolver: _Resolver
                  ) -> Tuple[Tuple[str, ...], Tuple[str, ...],
                             Tuple[str, ...]]:
    fields: List[str] = []
    media_types: List[str] = []
    resources: List[str] = []
    raw = operation.get("requestBody")
    if isinstance(raw, Mapping):
        # Walk the raw request body: resolving it would replace the $ref that
        # names a resource before we can record it.
        content = raw.get("content")
        if isinstance(content, Mapping):
            for media_type, media in content.items():
                media_types.append(str(media_type)[:96])
                if isinstance(media, Mapping):
                    schema = media.get("schema")
                    ref = schema.get("$ref") if isinstance(
                        schema, Mapping) else None
                    if isinstance(ref, str) and ref.startswith("#/"):
                        resources.append(ref[:256])
                    for name in _schema_field_names(
                            resolver.resolve(schema)):
                        if name not in fields:
                            fields.append(name)
    # Swagger 2.0: in: body / in: formData are declared as parameters.
    parameters = operation.get("parameters")
    if isinstance(parameters, list):
        for parameter in parameters:
            parameter = resolver.resolve(parameter)
            if not isinstance(parameter, Mapping):
                continue
            location = str(parameter.get("in", ""))
            if location not in ("body", "formData"):
                continue
            if location == "formData":
                name = safe_name(str(parameter.get("name", "")))
                if name and name not in fields:
                    fields.append(name)
                continue
            schema = parameter.get("schema")
            ref = schema.get("$ref") if isinstance(schema, Mapping) else None
            if isinstance(ref, str) and ref.startswith("#/"):
                resources.append(ref[:256])
            media = str((parameter.get("consumes") or ""))
            if media:
                media_types.append(media[:96])
            for name in _schema_field_names(resolver.resolve(schema)):
                if name not in fields:
                    fields.append(name)
    return (tuple(fields[:_MAX_SCHEMA_FIELDS]),
            tuple(sorted(set(media_types))),
            tuple(sorted(set(resources))))


def _operation_parameters(operation: Mapping[str, Any],
                          path_item: Mapping[str, Any],
                          resolver: _Resolver) -> Tuple[OpenAPIParameter, ...]:
    parameters: List[OpenAPIParameter] = []
    seen = set()
    combined: List[Any] = []
    for source in (path_item.get("parameters"), operation.get("parameters")):
        if isinstance(source, list):
            combined.extend(source)
    for raw in combined:
        parameter = resolver.resolve(raw)
        if not isinstance(parameter, Mapping):
            continue
        name = safe_name(str(parameter.get("name", "")))
        location = str(parameter.get("in", "") or "")[:16]
        if location == "formData":
            # A form field is a request-body field, not a query parameter.
            continue
        if location not in ("query", "path", "header", "cookie", "body"):
            continue
        if not name:
            continue
        key = (name, location)
        if key in seen:
            continue
        seen.add(key)
        schema = parameter.get("schema") if isinstance(
            parameter.get("schema"), Mapping) else {}
        schema_type = str((schema or {}).get("type", "") or
                          parameter.get("type", "") or "")[:32]
        parameters.append(OpenAPIParameter(
            name=name, location=location,
            required=bool(parameter.get("required")),
            schema_type=schema_type,
            style=str(parameter.get("style", "") or "")[:32],
            description=str(parameter.get("description", "") or "")[:200],
        ))
        if len(parameters) >= 128:
            break
    return tuple(parameters)


def load_openapi_document(source: Any) -> OpenAPIDocument:
    """Parse a local OpenAPI 2/3 document.  Never fetches anything."""
    document, reference = _read_source(source)
    if "openapi" in document:
        version = str(document.get("openapi", ""))
        if not version.startswith(("3.0", "3.1")):
            raise OpenAPIDocumentError(
                "unsupported OpenAPI version: %s" % version[:16])
    elif "swagger" in document:
        version = str(document.get("swagger", ""))
        if version != "2.0":
            raise OpenAPIDocumentError(
                "unsupported Swagger version: %s" % version[:16])
    else:
        raise OpenAPIDocumentError(
            "the document declares neither 'openapi' nor 'swagger'")
    paths = document.get("paths")
    if not isinstance(paths, Mapping):
        raise OpenAPIDocumentError("the document declares no paths object")

    resolver = _Resolver(document)
    info = document.get("info") if isinstance(document.get("info"), Mapping) \
        else {}
    limitations: List[str] = []
    if "swagger" in document:
        limitations.append(
            "Swagger 2.0 documents declare no response links; no documented "
            "operation sequence can be derived from this document")
    operations: List[OpenAPIOperation] = []
    for raw_path, raw_item in paths.items():
        if not isinstance(raw_item, Mapping):
            continue
        unresolved_item = raw_item
        if isinstance(raw_item.get("$ref"), str):
            limitations.append(
                "a path item is a local $ref; its operations were resolved "
                "locally and the path-item reference name is not retained")
        path_item = resolver.resolve(raw_item)
        if not isinstance(path_item, Mapping):
            continue
        for method in _ALL_METHODS:
            raw_operation = unresolved_item.get(method)
            if not isinstance(raw_operation, Mapping) or                     "$ref" in raw_operation:
                # A path item that is itself a $ref, or an operation that is
                # one, is read from the resolved copy; the reference name is
                # then unavailable, which the limitations record.
                raw_operation = path_item.get(method)
            if not isinstance(raw_operation, Mapping):
                continue
            operation = resolver.resolve(raw_operation)
            if not isinstance(operation, Mapping):
                continue
            # The *unresolved* operation is what declares references; using
            # the resolved copy would erase the $ref that names a resource.
            fields, media_types, resources = _request_body(
                raw_operation, resolver)
            security = _security_names(
                operation.get("security", document.get("security")), resolver)
            operations.append(OpenAPIOperation(
                path_template=str(raw_path)[:512],
                method=method,
                operation_id=str(
                    operation.get("operationId", "") or "")[:128] or
                    "%s_%s" % (method, re.sub(r"[^A-Za-z0-9]+", "_",
                                              str(raw_path)).strip("_")),
                summary=str(operation.get("summary", "") or "")[:300],
                parameters=_operation_parameters(
                    operation, path_item, resolver),
                request_body_fields=fields,
                request_body_media_types=media_types,
                security=security,
                links=_operation_links(operation, resolver),
                tags=tuple(str(t)[:64] for t in operation.get("tags") or ()
                           if str(t).strip()),
                deprecated=bool(operation.get("deprecated")),
                servers=_server_urls(document, operation),
                resource_references=resources,
            ))
            if len(operations) >= 2000:
                limitations.append(
                    "the document declares more than 2000 operations; the "
                    "inventory is bounded")
                break
        if len(operations) >= 2000:
            break
    if resolver.external:
        limitations.append(
            "external $ref targets were not fetched: %s"
            % ", ".join(sorted(set(resolver.external))[:8]))
    schemes: Dict[str, Dict[str, Any]] = {}
    raw_schemes = document.get("components", {}) if isinstance(
        document.get("components"), Mapping) else {}
    security_defs = raw_schemes.get("securitySchemes")
    if not isinstance(security_defs, Mapping):
        security_defs = document.get("securityDefinitions")
    if isinstance(security_defs, Mapping):
        for name, scheme in security_defs.items():
            if not isinstance(scheme, Mapping):
                continue
            schemes[str(name)[:96]] = {
                "type": str(scheme.get("type", ""))[:32],
                "scheme": str(scheme.get("scheme", ""))[:32],
                "in": str(scheme.get("in", ""))[:16],
                "name": safe_name(str(scheme.get("name", ""))),
                "flow": str(scheme.get("flow", ""))[:32],
                # Values are never read: a scheme is a declaration.
            }
    digest = hashlib.sha256(json.dumps(
        document, sort_keys=True, default=str).encode(
            "utf-8")).hexdigest()
    return OpenAPIDocument(
        document_version=version,
        title=str(info.get("title", ""))[:200],
        api_version=str(info.get("version", ""))[:64],
        servers=tuple(sorted({url for op in operations for url in op.servers})),
        security_schemes=schemes,
        global_security=_security_names(document.get("security"), resolver),
        operations=tuple(operations),
        limitations=tuple(limitations),
        external_references=tuple(sorted(set(resolver.external))),
        source_reference=reference,
        digest=digest,
        raw_node_count=_count_nodes(document),
    )


# ---------------------------------------------------------------------------
# Publication as acquisition candidates
# ---------------------------------------------------------------------------


def _base_url(operation: OpenAPIOperation, *, asset: str,
              asset_hosts: Sequence[str]) -> Tuple[str, bool]:
    """The operation's first in-scope server (including its base path)."""
    allowed = {str(h).lower().lstrip(".") for h in asset_hosts if str(h)}
    allowed.add(str(asset).lower())
    for server in operation.servers:
        url = str(server)
        if "{" in url:  # a templated server variable names no host
            url = re.sub(r"\{[^}]*\}", "", url).rstrip("/")
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        host = parts.hostname.lower()
        if any(host == candidate or host.endswith("." + candidate)
               for candidate in allowed if candidate):
            return ("%s://%s%s" % (parts.scheme, parts.netloc,
                                   (parts.path or "").rstrip("/"))), True
    for server in operation.servers:
        try:
            parts = urlsplit(str(server))
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.hostname:
            return ("%s://%s%s" % (parts.scheme, parts.netloc,
                                   (parts.path or "").rstrip("/"))), False
    return "https://%s" % str(asset).lower(), True


def _route_template_for(base: str, path_template: str) -> str:
    """The operation's template including the server's own base path."""
    try:
        prefix = (urlsplit(base).path or "").rstrip("/")
    except ValueError:
        prefix = ""
    return normalize_route_template(prefix + path_template)


def openapi_to_bundle(
        document: OpenAPIDocument, *, program_id: str, asset: str,
        request_id: str = "", authorization_id: str = "",
        capability_id: str = "controlled_openapi_schema_observation",
        approval: Optional[ApprovalScope] = None,
        asset_hosts: Sequence[str] = (),
) -> AcquisitionBundle:
    """Turn a parsed document into typed candidates, without any request."""
    candidates: List[AcquisitionCandidate] = []
    blocked: List[Mapping[str, Any]] = []
    limitations = list(document.limitations)

    def provenance(operation_id: str, extraction_method: str,
                   confidence: float, reason: str, source_url: str
                   ) -> Dict[str, Any]:
        return evidence_provenance(
            source_evidence="openapi:%s:%s" % (
                document.digest[:16], operation_id)[:200],
            extraction_method=extraction_method,
            confidence=confidence,
            eligibility_reason=reason,
            source_kind="documented_source",
            source_url=source_url,
            request_id=request_id,
            authorization_id=authorization_id,
            capability_id=capability_id,
            principal_context="document-only",
            transport="document",
            retention_kind="documented_specification",
            redaction="suppressed",
            in_scope=True,
            scope_detail="declared by the program's own schema document",
        )

    for operation in document.operations:
        base, in_scope = _base_url(operation, asset=asset,
                                   asset_hosts=asset_hosts)
        target = sanitize_target(base + operation.path_template)
        execution_class = operation.execution_class
        contract = execution_contract(
            execution_class, method=operation.method.upper(), target=target,
            approval=approval)
        operation_provenance = provenance(
            operation.operation_id, "openapi_operation", 0.95,
            ("the program's schema document declares this operation, its "
             "parameters and its security requirement"), target)
        if not in_scope:
            operation_provenance = dict(operation_provenance)
            operation_provenance["in_scope"] = False
            operation_provenance["scope_detail"] = (
                "the operation's server is not a declared asset host")
            blocked.append({
                "code": BlockerCode.OUT_OF_SCOPE_ASSET,
                "operation_id": operation.operation_id,
                "detail": ("the document names a server outside the program's "
                           "declared asset hosts; no candidate is admissible"),
                "target": target,
            })
        candidates.append(AcquisitionCandidate(
            kind="endpoint", program_id=program_id, asset=asset,
            method=operation.method.upper(),
            route_template=_route_template_for(base, operation.path_template),
            provenance=operation_provenance, execution=contract,
            name=operation.operation_id,
            resource_reference="",
            validated=in_scope))
        if not operation.read_only:
            blocked.append({
                "code": BlockerCode.WRITE_METHOD_BLOCKED,
                "operation_id": operation.operation_id,
                "detail": ("the schema advertises a %s operation; a documented "
                           "write is a description, not an approval"
                           % operation.method.upper()),
                "target": target,
            })
        for parameter in operation.parameters:
            parameter_provenance = provenance(
                operation.operation_id + ":" + parameter.name,
                "openapi_parameter", 0.9,
                ("the schema document declares this parameter on the "
                 "operation"), target)
            parameter_provenance = dict(parameter_provenance)
            if not in_scope:
                parameter_provenance["in_scope"] = False
            candidates.append(AcquisitionCandidate(
                kind="parameter", program_id=program_id, asset=asset,
                method=operation.method.upper(),
                route_template=_route_template_for(
                    base, operation.path_template),
                provenance=parameter_provenance,
                execution=execution_contract(
                    execution_class, method=operation.method.upper(),
                    target=target, approval=approval),
                name=parameter.name, location=parameter.location,
                validated=in_scope))
        for field in operation.request_body_fields:
            field_provenance = provenance(
                operation.operation_id + ":body:" + field,
                "openapi_request_body_field", 0.85,
                ("the schema document declares this request-body field"),
                target)
            field_provenance = dict(field_provenance)
            if not in_scope:
                field_provenance["in_scope"] = False
            candidates.append(AcquisitionCandidate(
                kind="parameter", program_id=program_id, asset=asset,
                method=operation.method.upper(),
                route_template=_route_template_for(
                    base, operation.path_template),
                provenance=field_provenance,
                execution=execution_contract(
                    execution_class, method=operation.method.upper(),
                    target=target, approval=approval),
                name=field, location="body", validated=in_scope))
        for reference in operation.resource_references:
            resource_provenance = provenance(
                operation.operation_id + ":resource:" + reference,
                "openapi_schema_reference", 0.9,
                ("the operation's schema references this named resource"),
                target)
            candidates.append(AcquisitionCandidate(
                kind="resource", program_id=program_id, asset=asset,
                method=operation.method.upper(),
                route_template=_route_template_for(
                    base, operation.path_template),
                provenance=resource_provenance,
                execution=execution_contract(
                    ExecutionClass.SCHEMA_READ, method="GET", target=target,
                    approval=approval),
                name=reference.rsplit("/", 1)[-1],
                resource_reference=reference, validated=in_scope))
        for link in operation.links:
            linked_id = str(link.get("operation_id", "") or "")
            linked = next((op for op in document.operations
                           if op.operation_id == linked_id), None)
            linked_target = sanitize_target(
                base + (linked.path_template if linked else
                        operation.path_template))
            linked_class = linked.execution_class if linked else \
                ExecutionClass.READ_ONLY_QUERY
            linked_method = linked.method.upper() if linked else "GET"
            link_provenance = provenance(
                operation.operation_id + ":link:" + str(link.get("name", "")),
                "openapi_link", 0.8,
                ("the document states this response names the linked "
                 "operation; the link is a sequence description, not a "
                 "permission to follow it"), linked_target)
            candidates.append(AcquisitionCandidate(
                kind="workflow", program_id=program_id, asset=asset,
                method=linked_method,
                route_template=normalize_route_template(
                    linked.path_template if linked else
                    operation.path_template),
                provenance=link_provenance,
                execution=execution_contract(
                    linked_class, method=linked_method, target=linked_target,
                    approval=approval),
                name=str(link.get("name", ""))[:96],
                location="link", validated=in_scope and linked is not None))
            if linked is None:
                blocked.append({
                    "code": "link_target_unresolved",
                    "operation_id": operation.operation_id,
                    "detail": ("a documented link names an operation id this "
                               "document does not declare"),
                })
    for reference in document.external_references:
        blocked.append({
            "code": BlockerCode.EXTERNAL_REFERENCE,
            "detail": ("an external $ref was not fetched; the adapter reads "
                       "only the document it was given"),
            "reference": reference,
        })
    bundle = AcquisitionBundle.from_candidates(
        program_id=program_id, asset=asset, source_kind="openapi_document",
        source_reference=document.source_reference, candidates=candidates,
        blocked=blocked, limitations=limitations, requests_made=0)
    return bundle


def document_publication(document: OpenAPIDocument, *,
                         bundle: AcquisitionBundle) -> Dict[str, Any]:
    """Publish the document against the existing semantic vocabulary."""
    provenance = {"authorization_id": "", "evidence_id": ""}
    if bundle.candidates:
        provenance = bundle.candidates[0].provenance
    return semantic_publication(
        "openapi_schema_document", provenance=provenance, established=True,
        detail=("parsed %d operations from an already-acquired document; no "
                "request was made" % len(document.operations)))
