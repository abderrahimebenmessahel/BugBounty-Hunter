"""Read-only GraphQL schema and operation discovery.

Two inputs, no transport
------------------------

1. A **schema artifact** produced by the existing bounded introspection
   transport (``agent.graphql_introspection``).  This module reads the safe
   ``__schema`` structure offline and classifies every root field as a query,
   a mutation or a subscription, together with its arguments and return type.
2. A **documented operation document** (a query file the operator already
   holds).  Each operation is parsed for its type, name and selected fields.

Neither input triggers a request.  Introspection is performed by the existing
single-purpose transport under its own authorization; this adapter never
introspects, never builds a query document and never sends one.

The query/mutation distinction is semantic, not textual
-------------------------------------------------------

``GraphQLOperationType`` is derived from the schema's own ``queryType`` /
``mutationType`` / ``subscriptionType`` roots, or from the operation keyword of
a documented operation.  A mutation is ``ExecutionClass.MUTATION`` and its
contract is denied unless a separate approval names that exact operation
fingerprint.  ``assert_read_only`` refuses a mutation under a read-only
approval *before* any transport could exist — this module has no transport at
all, so "cannot execute" is structural, not a flag.

Publication follows the existing vocabulary:
``graphql_input_definition`` for input types (evidence-required unless the
schema artifact carries an authorization reference) and the application
surface types for endpoint structure.  The ``graphql_mutation`` semantic is
never claimed here: it requires an authorized mutation observation with a
proven write effect, which this adapter deliberately cannot produce.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from agent.acquisition_contracts import (
    AcquisitionBundle, AcquisitionCandidate, AcquisitionError,
    AcquisitionRefused, ApprovalScope, BlockerCode, ExecutionClass,
    evidence_provenance, execution_contract, normalize_route_template,
    safe_name, sanitize_target, semantic_publication)

__all__ = [
    "GRAPHQL_SCHEMA_VERSION",
    "GraphQLArgument",
    "GraphQLField",
    "GraphQLInputType",
    "GraphQLInventory",
    "GraphQLOperation",
    "GraphQLOperationType",
    "GraphQLReadOnlyViolation",
    "assert_read_only",
    "capture_graphql_shape",
    "inventory_from_operation_document",
    "inventory_from_schema_artifact",
    "plan_graphql_operations",
    "plan_single_operation",
]

GRAPHQL_SCHEMA_VERSION = "bbh-graphql-acquisition-v1"

_MAX_TYPES = 2000
_MAX_FIELDS = 4000
_MAX_INPUT_TYPES = 500
_MAX_FIELDS_PER_TYPE = 400
_MAX_POST_DATA_BYTES = 64 * 1024
_MAX_GRAPHQL_FIELDS = 200

_GRAPHQL_KEYWORDS = frozenset({
    "query", "mutation", "subscription", "fragment", "on", "true", "false",
    "null", "schema", "type", "input", "enum", "interface", "union"})
_GRAPHQL_ENDPOINT_HINT = re.compile(
    r"(?i)(?:^|/)(?:api/)?graphql(?:/|$)|/gql(?:/|$)")


class GraphQLReadOnlyViolation(AcquisitionRefused):
    """A write-shaped GraphQL operation was requested under a read approval."""


class GraphQLOperationType(str, Enum):
    QUERY = "query"
    MUTATION = "mutation"
    SUBSCRIPTION = "subscription"
    UNKNOWN = "unknown"

    @property
    def execution_class(self) -> ExecutionClass:
        if self is GraphQLOperationType.QUERY:
            return ExecutionClass.READ_ONLY_QUERY
        if self is GraphQLOperationType.MUTATION:
            return ExecutionClass.MUTATION
        if self is GraphQLOperationType.SUBSCRIPTION:
            return ExecutionClass.SUBSCRIPTION
        return ExecutionClass.READ_ONLY_QUERY


@dataclasses.dataclass(frozen=True)
class GraphQLArgument:
    name: str
    type: str
    has_default: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "type": self.type,
                "has_default": bool(self.has_default)}


@dataclasses.dataclass(frozen=True)
class GraphQLField:
    name: str
    type: str
    args: Tuple[GraphQLArgument, ...] = ()
    description: str = ""
    parent_type: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "parent_type": self.parent_type,
            "type": self.type,
            "args": [a.to_dict() for a in self.args],
            "description": self.description[:200],
        }


@dataclasses.dataclass(frozen=True)
class GraphQLInputType:
    name: str
    fields: Tuple[Tuple[str, str], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name,
                "fields": [{"name": n, "type": t} for n, t in self.fields]}


@dataclasses.dataclass(frozen=True)
class GraphQLOperation:
    operation_type: GraphQLOperationType
    field_name: str
    args: Tuple[GraphQLArgument, ...] = ()
    return_type: str = ""
    description: str = ""
    endpoint: str = ""
    source: str = "schema"          # "schema" | "document"
    selected_fields: Tuple[str, ...] = ()

    @property
    def execution_class(self) -> ExecutionClass:
        return self.operation_type.execution_class

    @property
    def operation_fingerprint(self) -> str:
        return "gqop-" + hashlib.sha256("|".join((
            sanitize_target(self.endpoint), self.operation_type.value,
            self.field_name)).encode("utf-8")).hexdigest()[:24]

    @property
    def read_only(self) -> bool:
        return self.operation_type is GraphQLOperationType.QUERY

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": GRAPHQL_SCHEMA_VERSION,
            "operation_type": self.operation_type.value,
            "field_name": self.field_name,
            "endpoint": sanitize_target(self.endpoint),
            "execution_class": self.execution_class.value,
            "read_only": self.read_only,
            "operation_fingerprint": self.operation_fingerprint,
            "args": [a.to_dict() for a in self.args],
            "return_type": self.return_type,
            "description": self.description[:200],
            "source": self.source,
            "selected_fields": list(self.selected_fields),
        }


@dataclasses.dataclass(frozen=True)
class GraphQLInventory:
    endpoint: str
    query_type: str = ""
    mutation_type: str = ""
    subscription_type: str = ""
    operations: Tuple[GraphQLOperation, ...] = ()
    input_types: Tuple[GraphQLInputType, ...] = ()
    limitations: Tuple[str, ...] = ()
    source_reference: str = ""
    digest: str = ""
    schema_version: str = GRAPHQL_SCHEMA_VERSION

    @property
    def query_operations(self) -> Tuple[GraphQLOperation, ...]:
        return tuple(op for op in self.operations
                     if op.operation_type is GraphQLOperationType.QUERY)

    @property
    def mutation_operations(self) -> Tuple[GraphQLOperation, ...]:
        return tuple(op for op in self.operations
                     if op.operation_type is GraphQLOperationType.MUTATION)

    @property
    def subscription_operations(self) -> Tuple[GraphQLOperation, ...]:
        return tuple(op for op in self.operations
                     if op.operation_type is GraphQLOperationType.SUBSCRIPTION)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "endpoint": sanitize_target(self.endpoint),
            "query_type": self.query_type,
            "mutation_type": self.mutation_type,
            "subscription_type": self.subscription_type,
            "operation_count": len(self.operations),
            "query_count": len(self.query_operations),
            "mutation_count": len(self.mutation_operations),
            "subscription_count": len(self.subscription_operations),
            "operations": [op.to_dict() for op in self.operations],
            "input_types": [t.to_dict() for t in self.input_types],
            "limitations": list(self.limitations),
            "source_reference": self.source_reference[:400],
            "digest": self.digest,
            "requests_made": 0,
        }


# ---------------------------------------------------------------------------
# Offline schema interpretation
# ---------------------------------------------------------------------------


def _type_name(raw: Any, *, depth: int = 0) -> str:
    if not isinstance(raw, Mapping) or depth > 8:
        return ""
    kind = str(raw.get("kind", "") or "")
    name = str(raw.get("name", "") or "")
    of_type = raw.get("ofType")
    if kind == "NON_NULL":
        return _type_name(of_type, depth=depth + 1) + "!"
    if kind == "LIST":
        return "[" + _type_name(of_type, depth=depth + 1) + "]"
    return name


def _arguments(raw: Any) -> Tuple[GraphQLArgument, ...]:
    args: List[GraphQLArgument] = []
    if not isinstance(raw, list):
        return ()
    for item in raw[:128]:
        if not isinstance(item, Mapping):
            continue
        name = safe_name(str(item.get("name", "")))
        if not name:
            continue
        args.append(GraphQLArgument(
            name=name, type=_type_name(item.get("type")),
            has_default=item.get("defaultValue") is not None))
    return tuple(args)


def _fields_of(type_entry: Mapping[str, Any],
               parent: str) -> Tuple[GraphQLField, ...]:
    fields: List[GraphQLField] = []
    raw_fields = type_entry.get("fields")
    if not isinstance(raw_fields, list):
        return ()
    for item in raw_fields[:_MAX_FIELDS_PER_TYPE]:
        if not isinstance(item, Mapping):
            continue
        name = safe_name(str(item.get("name", "")))
        if not name:
            continue
        fields.append(GraphQLField(
            name=name, type=_type_name(item.get("type")),
            args=_arguments(item.get("args")),
            description=str(item.get("description", "") or ""),
            parent_type=parent))
    return tuple(fields)


def inventory_from_schema_artifact(
        artifact: Mapping[str, Any], *, endpoint: str,
        source_reference: str = "",
) -> GraphQLInventory:
    """Classify every root field of an already-acquired schema artifact."""
    if not isinstance(artifact, Mapping):
        raise AcquisitionError("a schema artifact must be an object")
    schema = artifact.get("__schema")
    if not isinstance(schema, Mapping):
        raise AcquisitionError(
            "the artifact carries no __schema structure; introspection may "
            "have been disabled")
    query_type = str((schema.get("queryType") or {}).get("name", "") or "") \
        if isinstance(schema.get("queryType"), Mapping) else ""
    mutation_raw = schema.get("mutationType")
    mutation_type = str((mutation_raw or {}).get("name", "") or "") \
        if isinstance(mutation_raw, Mapping) else ""
    subscription_raw = schema.get("subscriptionType")
    subscription_type = str((subscription_raw or {}).get("name", "") or "") \
        if isinstance(subscription_raw, Mapping) else ""
    types = schema.get("types")
    if not isinstance(types, list):
        raise AcquisitionError("the schema declares no types list")
    by_name: Dict[str, Mapping[str, Any]] = {}
    for entry in types[:_MAX_TYPES]:
        if isinstance(entry, Mapping):
            name = str(entry.get("name", "") or "")
            if name and name not in by_name:
                by_name[name] = entry
    limitations: List[str] = []
    operations: List[GraphQLOperation] = []
    input_types: List[GraphQLInputType] = []

    def add_root(type_name: str, operation_type: GraphQLOperationType) -> None:
        entry = by_name.get(type_name)
        if entry is None:
            limitations.append(
                "%s root %r is named but absent from the types list"
                % (operation_type.value, type_name))
            return
        for field in _fields_of(entry, type_name):
            operations.append(GraphQLOperation(
                operation_type=operation_type, field_name=field.name,
                args=field.args, return_type=field.type,
                description=field.description, endpoint=endpoint))

    if query_type:
        add_root(query_type, GraphQLOperationType.QUERY)
    else:
        limitations.append("the schema declares no query root type")
    if mutation_type:
        add_root(mutation_type, GraphQLOperationType.MUTATION)
    if subscription_type:
        add_root(subscription_type, GraphQLOperationType.SUBSCRIPTION)

    for name, entry in by_name.items():
        if str(entry.get("kind", "")) != "INPUT_OBJECT":
            continue
        raw_fields = entry.get("inputFields")
        if not isinstance(raw_fields, list):
            continue
        fields: List[Tuple[str, str]] = []
        for item in raw_fields[:64]:
            if not isinstance(item, Mapping):
                continue
            field_name = safe_name(str(item.get("name", "")))
            if field_name:
                fields.append((field_name, _type_name(item.get("type"))))
        if fields:
            input_types.append(GraphQLInputType(name=name, fields=tuple(fields)))
        if len(input_types) >= _MAX_INPUT_TYPES:
            limitations.append(
                "input types are bounded at %d; later definitions omitted"
                % _MAX_INPUT_TYPES)
            break

    # Deduplicate by (type, field) while preserving the schema order.
    seen = set()
    unique: List[GraphQLOperation] = []
    for operation in operations[:_MAX_FIELDS]:
        key = (operation.operation_type.value, operation.field_name)
        if key in seen:
            continue
        seen.add(key)
        unique.append(operation)
    digest = hashlib.sha256(json.dumps(
        {"endpoint": sanitize_target(endpoint),
         "schema": artifact}, sort_keys=True, default=str).encode(
             "utf-8")).hexdigest()
    return GraphQLInventory(
        endpoint=endpoint, query_type=query_type, mutation_type=mutation_type,
        subscription_type=subscription_type, operations=tuple(unique),
        input_types=tuple(input_types), limitations=tuple(limitations),
        source_reference=str(source_reference)[:400], digest=digest)


# ---------------------------------------------------------------------------
# Documented operation documents
# ---------------------------------------------------------------------------

_OPERATION_HEADER = re.compile(
    r"(?m)^[ \t]*(query|mutation|subscription)\b[ \t]*"
    r"([A-Za-z_][A-Za-z0-9_]*)?[^{]*\{")


def _operation_slices(text: str) -> List[Tuple[str, str, str]]:
    """Split a documented operation document into (type, name, body) slices."""
    slices: List[Tuple[str, str, str]] = []
    matches = list(_OPERATION_HEADER.finditer(text))[:_MAX_FIELDS]
    for index, match in enumerate(matches):
        start = match.start()
        end = matches[index + 1].start() if index + 1 < len(matches) \
            else len(text)
        slices.append((match.group(1), match.group(2) or "",
                       text[start:end]))
    if not slices and text.strip().startswith("{"):
        slices.append(("query", "", text))
    return slices


def _graphql_operation_shape(query_text: str) -> Tuple[str, str, List[str]]:
    text = str(query_text or "")[:_MAX_POST_DATA_BYTES]
    text = re.sub(r'"""(?:.|\n)*?"""', '""', text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"#[^\n]*", "", text)
    header = re.search(
        r"\b(query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?",
        text)
    if header:
        operation_type = header.group(1)
        operation_name = header.group(2) or ""
    else:
        operation_type = "query"
        operation_name = ""
    fields: List[str] = []
    depth = 0
    paren = 0
    previous = ""
    for match in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*|[{}\(\),:]", text):
        token = match.group(0)
        if token == "(":
            paren += 1
        elif token == ")":
            paren = max(0, paren - 1)
        elif token == "{":
            depth += 1
        elif token == "}":
            depth = max(0, depth - 1)
        elif token in (",", ":"):
            pass
        elif token.isidentifier() and paren == 0 and depth >= 1:
            if token in _GRAPHQL_KEYWORDS:
                previous = token
                continue
            following = text[match.end():match.end() + 8].lstrip()
            if previous != "on" and not following.startswith(":"):
                safe = safe_name(token)
                if safe and safe not in fields:
                    fields.append(safe)
                    if len(fields) >= _MAX_GRAPHQL_FIELDS:
                        break
            previous = token
            continue
        previous = token
    return operation_type, operation_name, fields


def _graphql_variable_names(query_text: str) -> List[str]:
    names: List[str] = []
    for match in re.finditer(r"\$([A-Za-z_][A-Za-z0-9_]*)", query_text):
        safe = safe_name(match.group(1))
        if safe and safe not in names:
            names.append(safe)
    return names[:64]


def capture_graphql_shape(post_data: str, content_type: str, url: str
                          ) -> Dict[str, Any]:
    """Extract a value-free GraphQL shape from a request body.

    Used by the browser workflow adapter on a request it has already blocked:
    the operation type, name, selected field names and variable *names* are
    retained; the query text and every value are dropped.
    """
    shape: Dict[str, Any] = {
        "schema_version": GRAPHQL_SCHEMA_VERSION,
        "graphql": False,
        "endpoint": sanitize_target(url),
        "operation_type": "unknown",
        "operation_name": "",
        "field_names": [],
        "variable_names": [],
    }
    text = str(post_data or "")[:_MAX_POST_DATA_BYTES]
    lowered_content = str(content_type or "").lower()
    looks_like_endpoint = bool(_GRAPHQL_ENDPOINT_HINT.search(
        urlsplit(str(url or "")).path or ""))
    query_text = ""
    variables: Mapping[str, Any] = {}
    if "json" in lowered_content or text.lstrip().startswith("{"):
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            payload = None
        if isinstance(payload, Mapping):
            candidate = payload.get("query")
            if isinstance(candidate, str) and candidate.strip():
                query_text = candidate
            raw_vars = payload.get("variables")
            if isinstance(raw_vars, Mapping):
                variables = raw_vars
            if not query_text and not looks_like_endpoint:
                return shape
        elif not looks_like_endpoint:
            return shape
    elif "graphql" in lowered_content:
        query_text = text
    else:
        return shape
    if not query_text and not looks_like_endpoint:
        return shape
    shape["graphql"] = True
    if query_text:
        operation_type, operation_name, fields = _graphql_operation_shape(
            query_text)
        shape["operation_type"] = operation_type
        shape["operation_name"] = operation_name
        shape["field_names"] = fields
        shape["variable_names"] = _graphql_variable_names(query_text)
    if variables:
        names = list(shape["variable_names"])
        for name in variables:
            safe = safe_name(str(name))
            if safe and safe not in names:
                names.append(safe)
        shape["variable_names"] = names[:64]
    return shape


def inventory_from_operation_document(
        text: str, *, endpoint: str = "",
        source_reference: str = "",
) -> GraphQLInventory:
    """Classify the operations of a documented query/mutation document."""
    if not isinstance(text, str) or not text.strip():
        raise AcquisitionError("an operation document is empty")
    operations: List[GraphQLOperation] = []
    limitations: List[str] = []
    for operation_type, name, body in _operation_slices(text):
        parsed_type, parsed_name, fields = _graphql_operation_shape(body)
        try:
            kind = GraphQLOperationType(operation_type)
        except ValueError:
            kind = GraphQLOperationType.UNKNOWN
        if kind is GraphQLOperationType.UNKNOWN:
            limitations.append(
                "an operation block declares no recognised operation type")
        if fields:
            field_name = name or parsed_name or fields[0]
        else:
            field_name = name or "anonymous"
        operations.append(GraphQLOperation(
            operation_type=kind,
            field_name=field_name[:128],
            endpoint=endpoint, source="document",
            selected_fields=tuple(fields)))
    if not operations:
        limitations.append("the document declares no operation")
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    return GraphQLInventory(
        endpoint=endpoint, operations=tuple(operations),
        limitations=tuple(limitations),
        source_reference=str(source_reference)[:400], digest=digest)


# ---------------------------------------------------------------------------
# Read-only enforcement and planning
# ---------------------------------------------------------------------------


def assert_read_only(operation: GraphQLOperation,
                     approval: Optional[ApprovalScope] = None) -> None:
    """Refuse a write-shaped operation under a read-only approval.

    This is the hard boundary: a mutation or subscription cannot pass, and
    since this module exposes no transport, "cannot execute" is structural.
    A mutation is admitted only when the approval names that operation's exact
    fingerprint — a separate, recorded operator decision.
    """
    if operation.operation_type is GraphQLOperationType.QUERY:
        if not operation.read_only:
            raise GraphQLReadOnlyViolation(
                BlockerCode.UNKNOWN_OPERATION_TYPE,
                "the operation's read-only flag contradicts its type")
        return
    if operation.operation_type is GraphQLOperationType.SUBSCRIPTION:
        raise GraphQLReadOnlyViolation(
            BlockerCode.SUBSCRIPTION_BLOCKED,
            "a subscription is write-shaped and is refused")
    if operation.operation_type is GraphQLOperationType.MUTATION:
        if approval.permits(ExecutionClass.MUTATION,
                            operation.operation_fingerprint):
            return
        raise GraphQLReadOnlyViolation(
            BlockerCode.MUTATION_BLOCKED,
            "a mutation cannot execute under a read-only query approval; it "
            "needs a separate mutation approval naming %s"
            % operation.operation_fingerprint)
    raise GraphQLReadOnlyViolation(
        BlockerCode.UNKNOWN_OPERATION_TYPE,
        "an operation of unknown type is never treated as a read")


def plan_single_operation(operation: GraphQLOperation,
                          approval: Optional[ApprovalScope] = None
                          ) -> Dict[str, Any]:
    """A query-only plan.  No transport, no request, no GraphQL client."""
    contract = execution_contract(
        operation.execution_class, method="POST",
        target=operation.endpoint, approval=approval,
        action_fingerprint=operation.operation_fingerprint)
    allowed = contract.permitted and operation.operation_type is \
        GraphQLOperationType.QUERY
    if not allowed:
        assert_read_only(operation, approval)
    return {
        "schema_version": GRAPHQL_SCHEMA_VERSION,
        "operation": operation.to_dict(),
        "contract": contract.to_dict(),
        "transport": "none",
        "executable": False,
        "requires_execution_capability": (
            "a registered GraphQL query execution capability and a separate "
            "operator approval; this adapter never sends a GraphQL request"),
    }


def plan_graphql_operations(
        inventory: GraphQLInventory, *, program_id: str, asset: str,
        request_id: str = "", authorization_id: str = "",
        capability_id: str = "controlled_graphql_schema_acquisition",
        approval: Optional[ApprovalScope] = None,
) -> AcquisitionBundle:
    """Publish every root field as a typed candidate, writes refused."""
    candidates: List[AcquisitionCandidate] = []
    blocked: List[Mapping[str, Any]] = []
    limitations = list(inventory.limitations)

    def provenance(identity: str, extraction_method: str, confidence: float,
                   reason: str) -> Dict[str, Any]:
        return evidence_provenance(
            source_evidence="graphql:%s:%s" % (
                (inventory.digest or "")[:16], identity)[:200],
            extraction_method=extraction_method,
            confidence=confidence,
            eligibility_reason=reason,
            source_kind="structured_application_evidence",
            source_url=inventory.endpoint,
            request_id=request_id,
            authorization_id=authorization_id,
            capability_id=capability_id,
            principal_context="schema-artifact",
            transport="document",
            retention_kind="documented_specification",
            redaction="suppressed",
            in_scope=True,
            scope_detail="schema or document attributed to the asset",
        )

    endpoint_template = normalize_route_template(inventory.endpoint) \
        if inventory.endpoint else "/graphql"
    for operation in inventory.operations:
        contract = execution_contract(
            operation.execution_class, method="POST",
            target=inventory.endpoint, approval=approval,
            action_fingerprint=operation.operation_fingerprint)
        operation_provenance = provenance(
            operation.operation_type.value + ":" + operation.field_name,
            "graphql_schema_root_field" if operation.source == "schema"
            else "graphql_documented_operation", 0.95,
            ("the %s root type declares this %s field"
             % (operation.operation_type.value, operation.operation_type.value))
            if operation.source == "schema"
            else "the documented operation declares this field")
        candidates.append(AcquisitionCandidate(
            kind="graphql_operation", program_id=program_id, asset=asset,
            method="POST", route_template=endpoint_template,
            provenance=operation_provenance, execution=contract,
            name=operation.field_name,
            location="graphql_%s" % operation.operation_type.value,
            resource_reference=inventory.endpoint))
        for argument in operation.args:
            argument_provenance = provenance(
                operation.operation_type.value + ":" + operation.field_name +
                ":" + argument.name, "graphql_argument", 0.85,
                ("the schema declares this argument on the root field"))
            candidates.append(AcquisitionCandidate(
                kind="parameter", program_id=program_id, asset=asset,
                method="POST", route_template=endpoint_template,
                provenance=argument_provenance,
                execution=execution_contract(
                    operation.execution_class, method="POST",
                    target=inventory.endpoint, approval=approval,
                    action_fingerprint=operation.operation_fingerprint),
                name=argument.name, location="graphql_argument"))
        if operation.operation_type is GraphQLOperationType.MUTATION:
            blocked.append({
                "code": BlockerCode.MUTATION_BLOCKED,
                "operation_fingerprint": operation.operation_fingerprint,
                "operation_name": operation.field_name[:64],
                "detail": ("the schema advertises this mutation; a mutation "
                           "executes only under a separate approval naming "
                           "this exact operation fingerprint"),
            })
        elif operation.operation_type is GraphQLOperationType.SUBSCRIPTION:
            blocked.append({
                "code": BlockerCode.SUBSCRIPTION_BLOCKED,
                "operation_fingerprint": operation.operation_fingerprint,
                "operation_name": operation.field_name[:64],
                "detail": ("the schema advertises this subscription; it is "
                           "write-shaped and refused"),
            })
        elif operation.operation_type is GraphQLOperationType.UNKNOWN:
            blocked.append({
                "code": BlockerCode.UNKNOWN_OPERATION_TYPE,
                "operation_name": operation.field_name[:64],
                "detail": ("an operation of unknown type is never treated as "
                           "a read"),
            })
    for input_type in inventory.input_types:
        input_provenance = provenance(
            "input:" + input_type.name, "graphql_input_definition", 0.9,
            ("the schema declares this input object and its field set"))
        candidates.append(AcquisitionCandidate(
            kind="resource", program_id=program_id, asset=asset,
            method="POST", route_template=endpoint_template,
            provenance=input_provenance,
            execution=execution_contract(
                ExecutionClass.SCHEMA_READ, method="GET",
                target=inventory.endpoint, approval=approval),
            name=input_type.name, location="graphql_input",
            resource_reference="#/input/%s" % input_type.name))
    bundle = AcquisitionBundle.from_candidates(
        program_id=program_id, asset=asset, source_kind="graphql_schema",
        source_reference=inventory.source_reference or inventory.endpoint,
        candidates=candidates, blocked=blocked, limitations=limitations,
        requests_made=0)
    return bundle


def schema_publication(inventory: GraphQLInventory, *,
                       bundle: AcquisitionBundle) -> Dict[str, Any]:
    """Publish the schema's input definitions against the vocabulary."""
    provenance = {"authorization_id": "", "evidence_id": ""}
    if bundle.candidates:
        provenance = bundle.candidates[0].provenance
    return semantic_publication(
        "graphql_input_definition", provenance=provenance,
        established=bool(inventory.input_types),
        detail=("classified %d root fields and %d input types from an "
                "already-acquired artifact; no request was made"
                % (len(inventory.operations), len(inventory.input_types))))
