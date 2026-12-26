"""Stable acquisition interface for browser and documented-source adapters.

One vocabulary for *what a candidate is*, *what executing it would mean* and
*what evidence named it*, shared by the browser workflow adapter, the OpenAPI
adapter and the GraphQL read-only adapter, and consumed by Models 1, 2 and 3.

Mission invariants
------------------

- **A candidate is not authorization.**  Every candidate carries an
  ``ExecutionContract``; a contract says what approval a *future* execution
  would need.  Nothing here dispatches a request, starts a browser, mints an
  envelope or records approval.
- **Write classes are denied by default.**  ``STATE_CHANGING``,
  ``TEST_DATA_SUBMISSION``, ``MUTATION`` and ``SUBSCRIPTION`` are refused unless
  an approval scope names that exact action's fingerprint.  An empty scope —
  the only scope this module constructs without an operator decision — denies
  every write class.  A schema advertising a write operation is never a
  reason to permit it.
- **Provenance is mandatory.**  A candidate without source evidence, extractor,
  confidence and an eligibility reason is discarded, not down-weighted
  (mirroring ``agent/application_surface.py``).
- **Values and secrets never enter a durable artifact.**  Route templates
  carry parameter *names*; ``sanitize_target`` strips query values and
  userinfo; secret-shaped names are dropped by the existing
  ``_safe_parameter_name`` policy.
- **Route identity is normalized.**  Locale prefixes, duplicate slashes,
  trailing slashes, OpenAPI path-template parameters and identifier-shaped
  segments collapse to one deterministic key, so a restart or a second locale
  cannot create a duplicate operation.

Version tokens follow the codebase convention (``bbh-*-v1``).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import time
from enum import Enum
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional
from typing import Tuple
from urllib.parse import urlsplit

from agent.application_surface import (
    ExtractionProvenance, _is_static_path, _path_of, _safe_parameter_name)

__all__ = [
    "ACQUISITION_SCHEMA_VERSION",
    "APPROVAL_SCOPE_VERSION",
    "CHECKPOINT_SCHEMA_VERSION",
    "EXECUTION_CONTRACT_VERSION",
    "PROVENANCE_SCHEMA_VERSION",
    "AcquisitionBundle",
    "AcquisitionCandidate",
    "AcquisitionError",
    "AcquisitionRefused",
    "ApprovalScope",
    "BlockerCode",
    "DiscoveryCheckpoint",
    "ExecutionClass",
    "ExecutionContract",
    "READ_EXECUTION_CLASSES",
    "WRITE_EXECUTION_CLASSES",
    "completion_key",
    "evidence_provenance",
    "execution_contract",
    "normalize_route_key",
    "normalize_route_template",
    "route_signature",
    "safe_name",
    "sanitize_target",
    "semantic_publication",
]

ACQUISITION_SCHEMA_VERSION = "bbh-acquisition-v1"
EXECUTION_CONTRACT_VERSION = "bbh-execution-contract-v1"
APPROVAL_SCOPE_VERSION = "bbh-acquisition-approval-v1"
PROVENANCE_SCHEMA_VERSION = "bbh-evidence-prov-v1"
CHECKPOINT_SCHEMA_VERSION = "bbh-acquisition-checkpoint-v1"


class AcquisitionError(ValueError):
    """Malformed adapter input or contract violation (never carries secrets)."""


class AcquisitionRefused(RuntimeError):
    """An action/candidate was refused before any transport was touched."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------
# Execution classes
# ---------------------------------------------------------------------------


class ExecutionClass(str, Enum):
    """The explicit action classes an acquisition adapter may describe.

    A description is not a permit: ``execution_contract`` decides whether the
    class is permitted under the approval scope in force.
    """

    READ_ONLY_NAVIGATION = "read_only_navigation"
    OBSERVATION_ONLY = "observation_only"
    FILL_WITHOUT_SUBMIT = "fill_without_submit"
    TEST_DATA_SUBMISSION = "test_data_submission"
    STATE_CHANGING = "state_changing"
    WRITE_OPERATION = "write_operation"
    READ_ONLY_QUERY = "read_only_query"
    MUTATION = "mutation"
    SUBSCRIPTION = "subscription"
    SCHEMA_READ = "schema_read"


#: Read-only classes.  A read-only approval permits these and nothing else.
READ_EXECUTION_CLASSES: FrozenSet[str] = frozenset({
    ExecutionClass.READ_ONLY_NAVIGATION.value,
    ExecutionClass.OBSERVATION_ONLY.value,
    ExecutionClass.FILL_WITHOUT_SUBMIT.value,
    ExecutionClass.READ_ONLY_QUERY.value,
    ExecutionClass.SCHEMA_READ.value,
})

#: Write-capable classes.  Denied unless an approval names the exact action.
WRITE_EXECUTION_CLASSES: FrozenSet[str] = frozenset({
    ExecutionClass.TEST_DATA_SUBMISSION.value,
    ExecutionClass.STATE_CHANGING.value,
    ExecutionClass.WRITE_OPERATION.value,
    ExecutionClass.MUTATION.value,
    ExecutionClass.SUBSCRIPTION.value,
})


class BlockerCode:
    """Precise, stable blocker codes (safe to surface in a UI or report)."""

    READ_ONLY_APPROVAL_MISSING = "read_only_approval_missing"
    SEPARATE_APPROVAL_MISSING = "separate_approval_missing"
    APPROVAL_BINDING_MISMATCH = "approval_binding_mismatch"
    STATE_CHANGING_BLOCKED = "state_changing_blocked_by_default"
    TEST_DATA_SUBMISSION_BLOCKED = "test_data_submission_requires_separate_approval"
    MUTATION_BLOCKED = "graphql_mutation_requires_separate_approval"
    SUBSCRIPTION_BLOCKED = "graphql_subscription_requires_separate_approval"
    WRITE_METHOD_BLOCKED = "schema_advertises_write_operation"
    ORIGIN_NOT_ATTESTED = "origin_not_attested"
    OUT_OF_SCOPE_ASSET = "out_of_scope_asset"
    ARBITRARY_CLICK_BLOCKED = "arbitrary_click_blocked"
    FORM_SUBMISSION_BLOCKED = "form_submission_blocked"
    UNSUPPORTED_METHOD = "unsupported_method"
    EXTERNAL_REFERENCE = "external_reference_not_fetched"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    GUARDIAN_REFUSED = "guardian_refused"
    GUARDIAN_UNAVAILABLE = "guardian_unavailable"
    UNKNOWN_OPERATION_TYPE = "unknown_graphql_operation_type"
    MALFORMED_DOCUMENT = "malformed_documented_source"
    NOT_PERMITTED_FOR_PLANNER = "not_permitted_for_planner"


# ---------------------------------------------------------------------------
# Approval scope and execution contracts
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ApprovalScope:
    """What one already-recorded approval actually permits.

    ``read_only`` covers the five read classes.  ``write_action_fingerprints``
    is the *only* path to a write class: an approval that names this exact
    action's fingerprint.  It is empty unless an operator approved a specific
    action; there is no wildcard, no "allow writes" flag, and no way for an
    adapter to add a fingerprint on its own.
    """

    approval_id: str
    read_only: bool = True
    write_action_fingerprints: FrozenSet[str] = frozenset()
    schema_version: str = APPROVAL_SCOPE_VERSION

    def __post_init__(self) -> None:
        if not str(self.approval_id).strip():
            raise AcquisitionError("an approval scope requires an identity")
        for fingerprint in self.write_action_fingerprints:
            text = str(fingerprint).strip()
            if len(text) < 8 or "*" in text:
                raise AcquisitionError(
                    "an approved fingerprint must name one exact action; "
                    "wildcards and short placeholders are refused")

    def permits(self, execution_class: ExecutionClass,
                action_fingerprint: str = "") -> bool:
        if execution_class.value in READ_EXECUTION_CLASSES:
            return bool(self.read_only)
        if execution_class.value in WRITE_EXECUTION_CLASSES:
            return bool(action_fingerprint) and \
                action_fingerprint in self.write_action_fingerprints
        return False


def read_only_approval(approval_id: str) -> ApprovalScope:
    """The only scope an adapter constructs without an operator decision."""
    return ApprovalScope(approval_id=approval_id, read_only=True)


def approval_with_action(approval_id: str, *action_fingerprints: str,
                         read_only: bool = True) -> ApprovalScope:
    """A scope naming exact, separately approved write actions.

    Constructing this does not approve anything: the caller must already hold
    a recorded operator approval for each fingerprint.  The adapter never
    calls it on its own.
    """
    return ApprovalScope(
        approval_id=approval_id, read_only=read_only,
        write_action_fingerprints=frozenset(
            str(fp) for fp in action_fingerprints if str(fp).strip()))


@dataclasses.dataclass(frozen=True)
class ExecutionContract:
    """What executing one candidate would require, and why it is refused now."""

    execution_class: ExecutionClass
    permitted: bool
    method: str
    target: str
    action_fingerprint: str = ""
    approval_requirement: str = ""
    blocker_code: str = ""
    blocker_detail: str = ""
    schema_version: str = EXECUTION_CONTRACT_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "execution_class": self.execution_class.value,
            "permitted": bool(self.permitted),
            "method": self.method,
            "target": self.target[:512],
            "action_fingerprint": self.action_fingerprint,
            "approval_requirement": self.approval_requirement,
            "blocker": (None if not self.blocker_code else {
                "code": self.blocker_code,
                "detail": self.blocker_detail[:500],
            }),
            "write_class": self.execution_class.value in WRITE_EXECUTION_CLASSES,
        }


_APPROVAL_REQUIREMENT = {
    "read_only_navigation": "read_only_acquisition_approval",
    "observation_only": "read_only_acquisition_approval",
    "fill_without_submit": "read_only_acquisition_approval",
    "read_only_query": "read_only_acquisition_approval",
    "schema_read": "read_only_acquisition_approval",
    "test_data_submission": "separate_fingerprint_bound_test_data_approval",
    "state_changing": "separate_fingerprint_bound_state_change_approval",
    "write_operation": "separate_fingerprint_bound_write_approval",
    "mutation": "separate_fingerprint_bound_mutation_approval",
    "subscription": "separate_fingerprint_bound_subscription_approval",
}

_BLOCKER_FOR_WRITE = {
    "test_data_submission": (
        BlockerCode.TEST_DATA_SUBMISSION_BLOCKED,
        "a test-data submission is a write; it executes only under a separate "
        "operator approval naming this exact action fingerprint"),
    "state_changing": (
        BlockerCode.STATE_CHANGING_BLOCKED,
        "state-changing actions are blocked by default and execute only under "
        "a separate operator approval naming this exact action fingerprint"),
    "write_operation": (
        BlockerCode.WRITE_METHOD_BLOCKED,
        "the documented source advertises this write operation; a documented "
        "write is a description, not an approval, and it executes only under "
        "a separate operator approval naming this exact operation"),
    "mutation": (
        BlockerCode.MUTATION_BLOCKED,
        "a GraphQL mutation executes only under a separate mutation approval "
        "naming this exact operation fingerprint; a schema advertising it is "
        "not approval"),
    "subscription": (
        BlockerCode.SUBSCRIPTION_BLOCKED,
        "a GraphQL subscription is write-shaped and is blocked; it needs a "
        "separate approval naming this exact operation fingerprint"),
}


def execution_contract(
        execution_class: ExecutionClass, *, method: str, target: str,
        approval: Optional[ApprovalScope] = None,
        action_fingerprint: str = "",
) -> ExecutionContract:
    """Derive the contract for one candidate.  Never approves anything."""
    cls = execution_class
    if not isinstance(cls, ExecutionClass):
        raise AcquisitionError("execution_contract requires an ExecutionClass")
    safe_target = sanitize_target(target)
    permitted = approval is not None and approval.permits(cls, action_fingerprint)
    blocker_code = ""
    blocker_detail = ""
    if not permitted:
        if cls.value in _BLOCKER_FOR_WRITE:
            blocker_code, blocker_detail = _BLOCKER_FOR_WRITE[cls.value]
            if action_fingerprint:
                blocker_detail = "%s (action %s)" % (
                    blocker_detail, action_fingerprint[:64])
        elif approval is None:
            blocker_code = BlockerCode.READ_ONLY_APPROVAL_MISSING
            blocker_detail = ("no acquisition approval is in force; a read "
                              "still needs a recorded approval")
        else:
            blocker_code = BlockerCode.APPROVAL_BINDING_MISMATCH
            blocker_detail = ("the approval in force does not permit this "
                              "execution class")
    return ExecutionContract(
        execution_class=cls,
        permitted=permitted,
        method=str(method or "GET").upper(),
        target=safe_target,
        action_fingerprint=action_fingerprint,
        approval_requirement=_APPROVAL_REQUIREMENT[cls.value],
        blocker_code=blocker_code,
        blocker_detail=blocker_detail,
    )


def require_permitted(contract: ExecutionContract) -> None:
    """Raise before any transport when a contract is not permitted."""
    if contract.permitted:
        return
    raise AcquisitionRefused(
        contract.blocker_code or BlockerCode.NOT_PERMITTED_FOR_PLANNER,
        contract.blocker_detail or "the execution contract is not permitted")


# ---------------------------------------------------------------------------
# Route normalisation
# ---------------------------------------------------------------------------

_LOCALE_SEGMENT = re.compile(
    r"(?i)^(?:en|en-us|en-gb|en-au|en-ca|de|de-de|fr|fr-fr|es|es-es|it|it-it|"
    r"nl|nl-nl|pt|pt-br|pt-pt|ja|ja-jp|ko|ko-kr|zh|zh-cn|zh-tw|ru|pl|sv|da|no|"
    r"fi|cs|sk|hu|ro|bg|el|tr|ar|he|th|vi|id|ms|uk|hr|sl|sr|lt|lv|et|is)$")
_TEMPLATE_PARAM = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\}$")
_IDENTIFIER_SEGMENT = re.compile(
    r"(?i)^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-"
    r"[0-9a-f]{12}|[0-9a-f]{16,})$")


def _merge_slashes(path: str) -> str:
    collapsed = re.sub(r"/{2,}", "/", path or "/")
    return collapsed or "/"


def _template_segment(segment: str) -> str:
    if segment == "{locale}":
        # Idempotent: normalising an already-normalised template must not turn
        # the locale marker into a generic identifier.
        return "{locale}"
    if _TEMPLATE_PARAM.match(segment):
        return "{id}"
    if _LOCALE_SEGMENT.match(segment):
        return "{locale}"
    if _IDENTIFIER_SEGMENT.match(segment):
        return "{id}"
    return segment


def normalize_route_template(url_or_path: str) -> str:
    """A display template: locale/id segments and query keys, no values."""
    text = str(url_or_path or "")
    if "://" in text:
        try:
            from urllib.parse import urlsplit
            parts = urlsplit(text)
        except ValueError:
            return "/"
        path = parts.path or "/"
        query = parts.query
    else:
        path, _, query = text.partition("?")
    path = _merge_slashes(path)
    segments = [_template_segment(s) for s in path.split("/") if s]
    template = "/" + "/".join(segments)
    if path.endswith("/") and template != "/":
        template += "/"
    keys: List[str] = []
    for part in query.split("&"):
        safe = _safe_parameter_name(part.split("=", 1)[0])
        if safe and safe not in keys:
            keys.append(safe)
    if keys:
        template += "?" + "&".join(sorted(keys))
    return template


def normalize_route_key(url_or_path: str) -> str:
    """The dedupe key: a locale prefix is dropped, so variants collapse.

    ``/en/api/items?query`` and ``/de/api/items?query`` both reduce to
    ``/api/items?query``.  The display template keeps ``{locale}`` so the
    evidence still says what was observed.
    """
    template = normalize_route_template(url_or_path)
    path, _, query = template.partition("?")
    segments = [s for s in path.split("/") if s]
    # A locale segment is a variant marker wherever it appears: the same route
    # is served under /en/, /api/en/ or a base path plus locale.  The display
    # template keeps {locale}, so the evidence still says what was observed.
    segments = [s for s in segments if s != "{locale}"]
    # A trailing slash names the same route for dedupe purposes.
    key = "/" + "/".join(segments)
    return key + (("?" + query) if query else "")


def route_signature(kind: str, method: str, url_or_path: str,
                    name: str = "", location: str = "") -> str:
    """One deterministic identity for a candidate."""
    return "|".join((
        str(kind).lower(), str(method or "GET").upper(),
        normalize_route_key(url_or_path), str(location).lower(),
        str(name)))


def sanitize_target(url: str) -> str:
    """A value-free, credential-free target for durable storage."""
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        from urllib.parse import urlsplit
        parts = urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return normalize_route_template(text)
    if parts.username is not None or parts.password is not None:
        netloc = parts.hostname or ""
        if parts.port:
            netloc += ":%d" % parts.port
    else:
        netloc = parts.netloc
    keys: List[str] = []
    for part in parts.query.split("&"):
        safe = _safe_parameter_name(part.split("=", 1)[0])
        if safe and safe not in keys:
            keys.append(safe)
    target = "%s://%s%s" % (parts.scheme, netloc.lower(), parts.path or "/")
    if keys:
        target += "?" + "&".join(sorted(keys))
    return target[:512]


def safe_name(name: str) -> str:
    return _safe_parameter_name(name)


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------


def evidence_provenance(
        *,
        source_evidence: str,
        extraction_method: str,
        confidence: float,
        eligibility_reason: str,
        source_kind: str,
        source_url: str,
        request_id: str = "",
        authorization_id: str = "",
        capability_id: str = "",
        principal_context: str = "",
        operation_fingerprint: str = "",
        transport: str = "browser",
        retention_kind: str = "observed_structure",
        redaction: str = "suppressed",
        observed_epoch: Optional[int] = None,
        in_scope: bool = True,
        scope_detail: str = "",
) -> Dict[str, Any]:
    """A provenance record that satisfies C3 and the existing surface schema.

    The returned mapping is a superset of ``ExtractionProvenance``'s fields, so
    it can be persisted unchanged in an application-surface record and read
    back by ``agent.application_surface`` without a translation table.
    """
    if not str(source_evidence).strip():
        raise AcquisitionError("provenance requires source evidence")
    if not str(extraction_method).strip():
        raise AcquisitionError("provenance requires an extraction method")
    if not str(eligibility_reason).strip():
        raise AcquisitionError("provenance requires an eligibility reason")
    confidence_value = float(confidence)
    if not 0.0 <= confidence_value <= 1.0:
        raise AcquisitionError("provenance confidence outside [0,1]")
    safe_url = sanitize_target(source_url)
    body = {
        "source_evidence": str(source_evidence)[:256],
        "extraction_method": str(extraction_method)[:96],
        "confidence": round(confidence_value, 3),
        "eligibility_reason": str(eligibility_reason)[:500],
        "source_kind": str(source_kind)[:48],
        "source_url": safe_url,
        "request_id": str(request_id)[:128],
        "authorization_id": str(authorization_id)[:128],
        "capability_id": str(capability_id)[:128],
        "principal_context": str(principal_context)[:128],
    }
    identity = hashlib.sha256(json.dumps(
        body, sort_keys=True).encode("utf-8")).hexdigest()
    body.update({
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "evidence_id": "prov-" + identity[:24],
        "operation_fingerprint": str(operation_fingerprint)[:128],
        "principal_handle": str(principal_context)[:128],
        "observed_epoch": int(observed_epoch if observed_epoch is not None
                              else time.time()),
        "transport": str(transport)[:48],
        "retention_kind": str(retention_kind)[:48],
        "redaction": str(redaction)[:32],
        "source_reference": ("surface:%s" % body["source_evidence"])[:512],
        "provenance_digest": identity,
        "in_scope": bool(in_scope),
        "scope_detail": str(scope_detail)[:256],
    })
    return body


def _provenance_from_mapping(raw: Mapping[str, Any]) -> ExtractionProvenance:
    return ExtractionProvenance(
        source_evidence=str(raw.get("source_evidence", "")),
        extraction_method=str(raw.get("extraction_method", "")),
        confidence=float(raw.get("confidence", 0) or 0),
        eligibility_reason=str(raw.get("eligibility_reason", "")),
        source_kind=str(raw.get("source_kind", "acquisition")),
        source_url=str(raw.get("source_url", "")),
        request_id=str(raw.get("request_id", "")),
        authorization_id=str(raw.get("authorization_id", "")),
        capability_id=str(raw.get("capability_id", "")))


# ---------------------------------------------------------------------------
# Candidates
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AcquisitionCandidate:
    """One endpoint, parameter, workflow, resource or GraphQL operation."""

    kind: str
    program_id: str
    asset: str
    method: str
    route_template: str
    provenance: Mapping[str, Any]
    execution: ExecutionContract
    name: str = ""
    location: str = ""
    resource_reference: str = ""
    validated: bool = True
    also_observed: int = 1
    schema_version: str = ACQUISITION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not str(self.kind).strip():
            raise AcquisitionError("a candidate requires a kind")
        if not isinstance(self.provenance, Mapping):
            raise AcquisitionError("a candidate requires provenance")
        _provenance_from_mapping(self.provenance)
        if not isinstance(self.execution, ExecutionContract):
            raise AcquisitionError("a candidate requires an ExecutionContract")

    @property
    def dedupe_key(self) -> str:
        # An endpoint's operationId is a label, not identity: the same method
        # and route declared twice (locale variant, duplicate path) is one
        # operation.  Names are identity for parameters, workflows and
        # GraphQL operations, where a different name is a different item.
        name = "" if self.kind == "endpoint" else self.name
        return route_signature(self.kind, self.method, self.route_template,
                               name, self.location)

    @property
    def candidate_id(self) -> str:
        digest = hashlib.sha256((
            str(self.program_id) + "\x00" + str(self.asset).lower() + "\x00" +
            self.dedupe_key + "\x00" + str(
                self.provenance.get("principal_context", ""))).encode(
                    "utf-8")).hexdigest()
        return "cand-" + digest[:24]

    @property
    def planner_ready(self) -> bool:
        """Validated, in-scope, evidence-backed and permitted for *planning*.

        ``permitted`` here means a read-class contract under an approval that
        exists.  It is never a licence to execute: execution still re-derives
        the contract at the transport boundary.
        """
        if self.kind not in ("endpoint", "parameter", "workflow",
                             "graphql_operation"):
            # A resource reference names structure, not a request.
            return False
        return bool(
            self.validated
            and self.execution.permitted
            and self.provenance.get("source_evidence")
            and self.provenance.get("eligibility_reason")
            and self.provenance.get("in_scope", True))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "candidate_id": self.candidate_id,
            "kind": self.kind,
            "program_id": self.program_id,
            "asset": self.asset.lower(),
            "method": self.method.upper(),
            "route_template": self.route_template,
            "name": self.name,
            "location": self.location,
            "resource_reference": self.resource_reference[:512],
            "validated": bool(self.validated),
            "planner_ready": self.planner_ready,
            "also_observed": int(self.also_observed),
            "dedupe_key": self.dedupe_key,
            "provenance": dict(self.provenance),
            "execution": self.execution.to_dict(),
        }


@dataclasses.dataclass(frozen=True)
class AcquisitionBundle:
    """Everything one acquisition pass learned, plus what it refused."""

    program_id: str
    asset: str
    source_kind: str
    source_reference: str
    candidates: Tuple[AcquisitionCandidate, ...] = ()
    blocked: Tuple[Mapping[str, Any], ...] = ()
    limitations: Tuple[str, ...] = ()
    requests_made: int = 0
    schema_version: str = ACQUISITION_SCHEMA_VERSION

    # -- construction -----------------------------------------------------

    @classmethod
    def from_candidates(
            cls, *, program_id: str, asset: str, source_kind: str,
            source_reference: str,
            candidates: Iterable[AcquisitionCandidate] = (),
            blocked: Iterable[Mapping[str, Any]] = (),
            limitations: Iterable[str] = (),
            requests_made: int = 0) -> "AcquisitionBundle":
        return cls(
            program_id=str(program_id), asset=str(asset).lower(),
            source_kind=str(source_kind)[:64],
            source_reference=sanitize_target(source_reference),
            candidates=tuple(candidates), blocked=tuple(blocked),
            limitations=tuple(limitations), requests_made=int(requests_made),
        ).deduplicated()

    @classmethod
    def merge(cls, *bundles: "AcquisitionBundle") -> "AcquisitionBundle":
        bundles = tuple(b for b in bundles if b is not None)
        if not bundles:
            raise AcquisitionError("merge requires at least one bundle")
        program_id = bundles[0].program_id
        asset = bundles[0].asset
        candidates: List[AcquisitionCandidate] = []
        blocked: List[Mapping[str, Any]] = []
        limitations: List[str] = []
        requests = 0
        kinds: List[str] = []
        for bundle in bundles:
            if bundle.program_id != program_id or \
                    bundle.asset.lower() != asset.lower():
                raise AcquisitionError(
                    "bundles from different programs/assets cannot merge")
            candidates.extend(bundle.candidates)
            blocked.extend(bundle.blocked)
            limitations.extend(bundle.limitations)
            requests += int(bundle.requests_made)
            if bundle.source_kind not in kinds:
                kinds.append(bundle.source_kind)
        return cls.from_candidates(
            program_id=program_id, asset=asset,
            source_kind="+".join(sorted(kinds)),
            source_reference=bundles[0].source_reference,
            candidates=candidates, blocked=blocked, limitations=limitations,
            requests_made=requests)

    # -- normalisation ----------------------------------------------------

    def deduplicated(self) -> "AcquisitionBundle":
        """Collapse duplicate routes; locale variants merge into one item."""
        ordered: Dict[str, AcquisitionCandidate] = {}
        for candidate in sorted(
                self.candidates,
                key=lambda c: (-float(c.provenance.get("confidence", 0) or 0),
                               c.dedupe_key, c.candidate_id)):
            existing = ordered.get(candidate.dedupe_key)
            if existing is None:
                ordered[candidate.dedupe_key] = candidate
                continue
            merged_provenance = dict(existing.provenance)
            if float(candidate.provenance.get("confidence", 0) or 0) > \
                    float(merged_provenance.get("confidence", 0) or 0):
                merged_provenance = dict(candidate.provenance)
            ordered[candidate.dedupe_key] = dataclasses.replace(
                existing,
                also_observed=existing.also_observed + 1,
                provenance=merged_provenance)
        return dataclasses.replace(
            self,
            candidates=tuple(sorted(ordered.values(),
                                    key=lambda c: c.dedupe_key)))

    # -- views ------------------------------------------------------------

    def planner_candidates(self) -> Tuple[AcquisitionCandidate, ...]:
        """Only what a planner may consider: in-scope, validated, permitted."""
        return tuple(sorted(
            (c for c in self.candidates if c.planner_ready),
            key=lambda c: (c.kind, c.route_template, c.location, c.name,
                           c.method)))

    def refused_candidates(self) -> Tuple[AcquisitionCandidate, ...]:
        return tuple(sorted(
            (c for c in self.candidates if not c.planner_ready),
            key=lambda c: c.dedupe_key))

    def to_surface_record(self) -> Dict[str, Any]:
        """An ``application_surface`` record the existing scheduler consumes.

        Endpoint items become endpoints; parameter and JSON/graphql field
        items become parameters; workflow items become workflows; resource
        items become the resource list.  No new schema is introduced.
        """
        endpoints: List[Dict[str, Any]] = []
        parameters: List[Dict[str, Any]] = []
        workflows: List[Dict[str, Any]] = []
        sequences: List[Dict[str, Any]] = []
        resources: List[str] = []
        seen_parameters = set()
        for candidate in self.candidates:
            # An inadmissible item is never published to a planner: out-of-
            # scope and unvalidated candidates stay visible only as refusals.
            if not candidate.validated:
                continue
            if not candidate.provenance.get("in_scope", True):
                continue
            provenance = dict(candidate.provenance)
            if candidate.kind == "endpoint":
                path = _path_of(candidate.route_template)
                if _is_static_path(path):
                    continue
                keys = [c.name for c in self.candidates
                        if c.kind == "parameter" and
                        normalize_route_key(c.route_template) ==
                        normalize_route_key(candidate.route_template) and
                        c.location == "query"]
                origin = ""
                try:
                    parts = urlsplit(str(provenance.get("source_url", "")))
                    if parts.scheme in ("http", "https") and parts.hostname:
                        origin = "%s://%s" % (parts.scheme, parts.netloc)
                except ValueError:
                    origin = ""
                if not origin:
                    origin = "https://%s" % self.asset.lower()
                endpoint = origin + candidate.route_template.split("?")[0]
                keys = sorted(set(k for k in keys if k))
                if keys:
                    endpoint += "?" + "&".join(keys)
                endpoints.append({
                    "endpoint": endpoint,
                    "method": candidate.method.upper(),
                    "kind": str(provenance.get("extraction_method", "acquisition")),
                    "parameters": keys,
                    "route_template": candidate.route_template,
                    "provenance": provenance,
                })
                if path not in resources:
                    resources.append(path)
            elif candidate.kind == "parameter":
                key = (candidate.name, candidate.location)
                if key in seen_parameters:
                    continue
                seen_parameters.add(key)
                parameters.append({
                    "name": candidate.name,
                    "location": candidate.location,
                    "provenance": provenance,
                })
            elif candidate.kind == "workflow":
                entry = {
                    "action_path": _path_of(candidate.route_template),
                    "action_endpoint": sanitize_target(candidate.route_template),
                    "method": candidate.method.upper(),
                    "provenance": provenance,
                }
                if candidate.location == "link":
                    # A documented link is a sequence, not a form: its name is
                    # a link label and must never become a query parameter.
                    sequences.append({
                        "name": candidate.name,
                        "endpoint": entry["action_endpoint"],
                        "method": entry["method"],
                        "provenance": provenance,
                    })
                else:
                    entry["field_names"] = (
                        [candidate.name] if candidate.name else [])
                    workflows.append(entry)
            elif candidate.kind == "resource":
                reference = candidate.resource_reference or candidate.name
                if reference and reference not in resources:
                    resources.append(reference[:512])
        return {
            "schema_version": "bbh-application-surface-v1",
            "program_id": self.program_id,
            "asset": self.asset.lower(),
            "root_path": "/",
            "endpoints": endpoints,
            "parameters": parameters,
            "workflows": workflows,
            "operation_sequences": sequences,
            "resources": resources,
            "blocked_reasons": [str(b.get("code", "")) for b in self.blocked
                                if b.get("code")],
            "source": self.source_kind,
            "source_reference": self.source_reference,
            "requests_made": int(self.requests_made),
        }

    @property
    def digest(self) -> str:
        payload = {
            "program_id": self.program_id,
            "asset": self.asset.lower(),
            "candidates": [c.to_dict() for c in self.candidates],
            "blocked": [dict(b) for b in self.blocked],
        }
        return hashlib.sha256(json.dumps(
            payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        planner = self.planner_candidates()
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "asset": self.asset.lower(),
            "source_kind": self.source_kind,
            "source_reference": self.source_reference,
            "requests_made": int(self.requests_made),
            "candidate_count": len(self.candidates),
            "planner_candidate_count": len(planner),
            "blocked_count": len(self.blocked),
            "candidates": [c.to_dict() for c in self.candidates],
            "planner_candidates": [c.to_dict() for c in planner],
            "blocked": [dict(b) for b in self.blocked],
            "limitations": list(self.limitations),
            "digest": self.digest,
        }


# ---------------------------------------------------------------------------
# Semantic publication (Evidence Architect's vocabulary, adopted by reference)
# ---------------------------------------------------------------------------


def semantic_publication(
        semantic_type: str, *, provenance: Mapping[str, Any],
        established: bool, detail: str = "",
) -> Dict[str, Any]:
    """Publish one acquisition fact against the existing semantic vocabulary.

    The vocabulary is Model 2's ``VOCABULARY_INDEX``; this function does not
    create a competing one.  A type is only marked ``claimable`` when the
    provenance carries an authorization reference *and* the adapter actually
    established it.  Otherwise it is published as ``evidence_required`` with
    the contract's own blockers, which is the truthful state.
    """
    from agent.semantic_vocabulary_contract import VOCABULARY_INDEX

    contract = VOCABULARY_INDEX.get(str(semantic_type))
    if contract is None:
        raise AcquisitionError(
            "no semantic vocabulary entry for %r" % (semantic_type,))
    authorization_id = str(provenance.get("authorization_id", "") or "")
    claimable = bool(established and authorization_id)
    return {
        "schema_version": "bbh-semantic-publication-v1",
        "semantic_type": contract.semantic_type,
        "derivation_rule": contract.derivation_rule,
        "derivation_rule_version": contract.derivation_rule_version,
        "operation_capability": contract.operation_capability,
        "producer_status": contract.producer_status.value
        if hasattr(contract.producer_status, "value")
        else str(contract.producer_status),
        "status": "claimable" if claimable else "evidence_required",
        "provenance_requirements": list(contract.provenance_requirements),
        "blockers": list(contract.blockers),
        "detail": str(detail)[:500],
        "evidence_id": str(provenance.get("evidence_id", ""))[:128],
        "authorization_id": authorization_id[:128],
        "redaction": str(provenance.get("redaction", "suppressed")),
    }


# ---------------------------------------------------------------------------
# Restart / completion checkpoint
# ---------------------------------------------------------------------------


def completion_key(kind: str, *, program_id: str, asset: str,
                   scope: str) -> str:
    """A deterministic key for one completed discovery scope."""
    return hashlib.sha256("|".join((
        str(kind).lower(), str(program_id), str(asset).lower(),
        str(scope))).encode("utf-8")).hexdigest()


class DiscoveryCheckpoint:
    """Durable 'this discovery already ran' marker.

    A restart reads the marker *before* starting a browser or reading a
    document, so a completed pass is never repeated.  The marker records the
    result digest, the request count and the completion epoch, and carries no
    response body, credential or query value.
    """

    def __init__(self, root: Path, *, program_id: str, asset: str) -> None:
        if not str(program_id).strip() or not str(asset).strip():
            raise AcquisitionError(
                "a discovery checkpoint requires a program and an asset")
        self.program_id = str(program_id)
        self.asset = str(asset).lower()
        self.directory = Path(root) / "acquisition_checkpoints"

    def _path(self, key: str) -> Path:
        return self.directory / ("%s.json" % str(key)[:32])

    def completed(self, key: str) -> Optional[Dict[str, Any]]:
        path = self._path(key)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(raw, dict):
            return None
        if str(raw.get("program_id", "")) != self.program_id or \
                str(raw.get("asset", "")) != self.asset:
            # A foreign marker is never treated as completion.
            return None
        return raw

    def mark(self, key: str, *, result_digest: str, requests_made: int,
             detail: str = "") -> Dict[str, Any]:
        record = {
            "schema_version": CHECKPOINT_SCHEMA_VERSION,
            "key": str(key),
            "program_id": self.program_id,
            "asset": self.asset,
            "result_digest": str(result_digest)[:128],
            "requests_made": int(requests_made),
            "detail": str(detail)[:500],
            "completed_epoch": int(time.time()),
            "raw_body_retained": False,
            "credentials_retained": False,
        }
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self._path(key)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(record, indent=2, sort_keys=True),
                       encoding="utf-8")
        os.replace(tmp, path)
        return record

    def already_completed_result(self, record: Mapping[str, Any]
                                 ) -> Dict[str, Any]:
        """The shape a refused re-run returns (0 requests, honest reason)."""
        return {
            "executed": False,
            "stop_reason": "already_completed",
            "detail": ("this discovery scope completed at epoch %s; a restart "
                       "does not repeat it" % record.get("completed_epoch")),
            "requests_made": 0,
            "checkpoint": dict(record),
        }
