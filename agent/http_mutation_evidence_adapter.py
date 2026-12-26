"""Bounded HTTP mutation evidence adapter (the missing paid-bug channel).

Phase 31 froze the live runner to a single GET adapter — deliberately: the
deterministic engine's safety story was proven for reads, and the mutation
capability contracts (``controlled_mutation_field_observation`` and its
siblings) existed only as *descriptions*, with no wired producer.  That is
why every campaign closed on low-severity or negative evidence: the bug
classes that actually pay — IDOR on write, mass assignment, stored XSS,
account-takeover flows — all need a request that CHANGES state, and the
engine could not send one.

This module adds that channel WITHOUT weakening any existing gate.  It is a
new module, not an edit to the frozen ones; it plugs into the same runner
under the same gates, and it adds exactly one thing the frozen engine could
not do: send ONE bounded, approved, human-authorized mutation.

What it inherits unchanged from the frozen safety story:

* ``allow_redirects=False`` — a 3xx is never followed (operator prompt §1.6);
  the redirect policy is the request's, never the adapter's choice.
* The ``ScopeValidator`` governs the final URL BEFORE transport, exactly as
  for GET: an out-of-scope host is refused before a socket opens.
* The ``PerDomainRateLimiter`` paces the request exactly as for GET.
* Evidence retention is the same contract: safe security headers only, a
  bounded body preview, the response classifier's verdict, and the full
  provenance copy the GET adapter retains.
* The authenticated permit is disposed in ``finally``, as for GET.
* The URL comes from the request's evidence references (SOURCE_FACT with
  ``source_field`` in ``["url", "endpoint", "asset"]``), exactly as for GET —
  the adapter never invents a target.

What is NEW, and deliberately conservative:

* The METHOD is bounded to POST/PUT/PATCH/DELETE — never GET (GET has its
  own adapter), never TRACE/CONNECT, never an arbitrary verb.
* The BODY is never generated, never inferred, never fuzzed.  It must arrive
  on the request's ``test_parameters`` together with a ``test_input_id``
  that resolves to a real ``AuthorizedTestInput``; a request without one is
  refused closed.  The agent cannot invent a mutation — it can only ask the
  operator for the value, which is the same boundary the prompt's §1.3/§3.4A
  already draw.
* The body is bounded (``MAX_BODY_BYTES``) and must be JSON-shaped: a
  mutation channel that can carry a 10 MB blob is an exfiltration channel.
* TRUST SEPARATION (the GraphQL-introspection lesson): this operation
  category is deliberately NOT in ``ConfirmationTrustPolicy``'s trusted
  set, so mutation evidence can establish semantics but can NEVER alone
  drive a CONFIRMED verdict.  A human adjudicates every mutation result,
  exactly as the prompt's section 8 requires.

One request, one response, one evidence record.  The one-shot execution
ledger counts it like any other request.
"""
from __future__ import annotations

import json
import math
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory, ControlledResearchRequest
from agent.external_adapter import ExternalEvidenceAdapter
from agent.http_get_evidence_adapter import (
    HttpGetEvidenceAdapter,
    PerDomainRateLimiter,
    RateLimitPolicy,
    ResponseClassifier,
)
from agent.research_planning import EvidenceType

try:  # pragma: no cover - optional collaborators, same as the GET adapter
    from scope_validator import AuthorizationResult, ScopeValidator
except Exception:  # pragma: no cover
    ScopeValidator = None  # type: ignore
    AuthorizationResult = None  # type: ignore


class MutationRefused(RuntimeError):
    """A mutation request that failed a channel precondition (fail-closed)."""


# The ONLY methods this channel may send.  GET is the read adapter's job;
# TRACE/CONNECT and arbitrary verbs are never mutations this project makes.
ALLOWED_MUTATION_METHODS = ("POST", "PUT", "PATCH", "DELETE")

# A mutation body is JSON, bounded, and human-authored.  8 KB is generous
# for a field-observation body and far too small to be an exfiltration
# channel.
MAX_BODY_BYTES = 8 * 1024

# The evidence-retention bounds are the GET adapter's own class constants —
# the mutation channel retains exactly what the read channel retains.
MAX_BODY_PREVIEW = HttpGetEvidenceAdapter.MAX_BODY_PREVIEW
MAX_RESPONSE_SIZE = HttpGetEvidenceAdapter.MAX_RESPONSE_SIZE

# The test_parameters keys the request must carry, all four, or the
# mutation is refused before transport.  ``mutation_parameter`` names the
# ONE field the human authorized; the body's value for that field must
# equal the AuthorizedTestInput's authorized value exactly.
_REQUIRED_PARAM_KEYS = ("mutation_method", "mutation_body",
                        "mutation_parameter", "mutation_test_input")

SAFE_HEADERS = [
    "Server",
    "Content-Type",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Credentials",
    "Set-Cookie",
]


class HttpMutationEvidenceAdapter(ExternalEvidenceAdapter):
    """Send ONE bounded, human-authorized mutation and retain its evidence.

    Constructing this adapter authorizes nothing: every precondition is
    re-checked inside :meth:`collect_evidence` against the request itself,
    because a request can be built anywhere and this adapter must not trust
    its own construction context.
    """

    def __init__(
        self,
        timeout: float = 15.0,
        max_body_preview: int = MAX_BODY_PREVIEW,
        max_body_bytes: int = MAX_BODY_BYTES,
        max_response_size: int = MAX_RESPONSE_SIZE,
        scope_validator=None,
        rate_limiter=None,
        response_classifier=None,
    ) -> None:
        if (not isinstance(timeout, (int, float)) or isinstance(timeout, bool)
                or not math.isfinite(timeout) or timeout <= 0 or timeout > 30):
            raise ValueError("timeout must be a finite positive value not exceeding 30 seconds")
        if (not isinstance(max_body_preview, int) or max_body_preview < 1
                or max_body_preview > MAX_BODY_PREVIEW):
            raise ValueError("max_body_preview must be between 1 and MAX_BODY_PREVIEW")
        if (not isinstance(max_body_bytes, int) or max_body_bytes < 1
                or max_body_bytes > MAX_BODY_BYTES):
            raise ValueError("max_body_bytes must be between 1 and MAX_BODY_BYTES")
        if (not isinstance(max_response_size, int) or max_response_size < 1
                or max_response_size > MAX_RESPONSE_SIZE):
            raise ValueError("max_response_size must be between 1 and MAX_RESPONSE_SIZE")
        self.timeout = float(timeout)
        self.max_body_preview = max_body_preview
        self.max_body_bytes = max_body_bytes
        self.max_response_size = max_response_size
        self.scope_validator = (scope_validator if scope_validator is not None
                                else (ScopeValidator() if ScopeValidator else None))
        self.rate_limiter = (rate_limiter if rate_limiter is not None
                             else PerDomainRateLimiter(
                                 RateLimitPolicy(minimum_interval_seconds=15.0)))
        self.response_classifier = (response_classifier
                                    if response_classifier is not None
                                    else ResponseClassifier())

    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == ControlledOperationCategory.HTTP_MUTATION_EVIDENCE_CHECK.value

    # -- preconditions ----------------------------------------------------

    def _extract(self, request: ControlledResearchRequest) -> Dict[str, Any]:
        """Read the mutation material off the request, or refuse closed.

        Every field is re-validated here, never trusted from wherever the
        request was built: the adapter is the last gate before the socket.
        """
        params = getattr(request, "test_parameters", None)
        if not isinstance(params, dict):
            raise MutationRefused("mutation request carries no test_parameters")
        for key in _REQUIRED_PARAM_KEYS:
            if key not in params or params[key] in (None, ""):
                raise MutationRefused("mutation request missing %s" % key)
        method = str(params["mutation_method"]).upper()
        if method not in ALLOWED_MUTATION_METHODS:
            raise MutationRefused("mutation method %r is not in the allowed set" % method)
        raw_body = params["mutation_body"]
        if not isinstance(raw_body, (dict, list)):
            raise MutationRefused("mutation body must be a JSON object or array")
        try:
            body_text = json.dumps(raw_body, ensure_ascii=False)
        except (TypeError, ValueError):
            raise MutationRefused("mutation body is not JSON-serializable")
        if len(body_text.encode("utf-8")) > self.max_body_bytes:
            raise MutationRefused("mutation body exceeds the %d-byte bound"
                                  % self.max_body_bytes)
        # The human-authorized test input must actually authorize the exact
        # (parameter, value) pair the body carries: an id alone proves
        # nothing, and a body field the human never approved is refused.
        test_input = params["mutation_test_input"]
        verify = getattr(test_input, "verify", None)
        if not callable(verify):
            raise MutationRefused("mutation_test_input is not an AuthorizedTestInput")
        parameter = str(params["mutation_parameter"])
        if parameter not in raw_body:
            raise MutationRefused("the authorized parameter %r is not in the body"
                                  % parameter)
        body_value = raw_body[parameter]
        if not isinstance(body_value, str):
            raise MutationRefused("the authorized parameter's body value must "
                                  "be a string")
        from agent.authorized_test_input import TestInputCategory
        if not test_input.verify(
                category=TestInputCategory.MUTATION_FIELD,
                parameter_name=parameter,
                value=body_value,
                program_id=request.program_id):
            raise MutationRefused("the supplied test input does not authorize "
                                  "this parameter/value/program")
        return {
            "method": method,
            "body_text": body_text,
            "test_input_id": str(getattr(test_input, "input_id", "")),
            "mutation_parameter": parameter,
        }

    def _extract_url(self, request: ControlledResearchRequest) -> Optional[str]:
        """Extract the URL from evidence references, exactly as GET does."""
        for ref in request.evidence_references:
            if (ref.evidence_type == EvidenceType.SOURCE_FACT
                    and ref.source_field in ("url", "endpoint", "asset")):
                return ref.source_value
        return None

    def _blocked(self, request: ControlledResearchRequest,
                 rationale: str) -> Tuple[EvidenceResult, Optional[Any]]:
        """A refused mutation, with the same provenance the GET adapter keeps."""
        return EvidenceResult(
            result_id="res-%s-%s" % (request.request_id,
                                     request.operation_category.value),
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.BLOCKED,
            status_rationale="mutation refused: %s" % rationale,
            evidence_collected=[],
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
            evidence_references=[r.to_dict() for r in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions,
            test_parameters=dict(request.test_parameters),
        ), None

    # -- execution ---------------------------------------------------------

    def collect_evidence(
        self, request: ControlledResearchRequest, *, authenticated_permit=None
    ) -> Tuple[EvidenceResult, Optional[Any]]:
        """Send the ONE approved mutation and retain its evidence.

        The permit is disposed in ``finally`` exactly as for GET: disposal
        is structural, not best-effort.
        """
        try:
            material = self._extract(request)
        except MutationRefused as exc:
            return self._blocked(request, str(exc))
        url = self._extract_url(request)
        if not url:
            return self._blocked(request, "no URL evidence reference on the request")
        if not str(url).lower().startswith(("http://", "https://")):
            return self._blocked(request, "URL must use http or https scheme")
        # Scope is re-checked at the adapter, as for GET: the runner's own
        # check is not sufficient because this adapter may be invoked
        # directly by an operator runner.
        parsed = urlparse(str(url))
        host = parsed.hostname or ""
        if not host:
            return self._blocked(
                request, "URL must contain a valid hostname")
        # A hostname-only scope match is not enough for a mutation: it loses
        # the path the programme authorized and it never classifies the
        # destination.  Check both before the transport is reached.
        from agent.execution_safety import (
            DestinationPolicy, classify_destination)
        destination = classify_destination(
            str(url), **getattr(self, "destination_policy",
                                DestinationPolicy()).as_kwargs())
        if not destination.allowed:
            return self._blocked(
                request, "destination refused (%s): %s"
                % (destination.destination_class.value, destination.reason))
        if self.scope_validator is not None and AuthorizationResult is not None:
            if self.scope_validator.validate_url(
                    request.program_id, str(url)) is not AuthorizationResult.AUTHORIZED:
                return self._blocked(
                    request,
                    "ScopeValidator does not authorize %s" % str(url))
        if self.rate_limiter is not None:
            allowed, rationale = self.rate_limiter.try_acquire(host)
            if not allowed:
                return self._blocked(
                    request, "Rate limit exceeded: %s" % rationale)
        headers = dict(HttpGetEvidenceAdapter.DEFAULT_REQUEST_HEADERS)
        headers["Content-Type"] = "application/json"
        import requests
        try:
            response = requests.request(
                material["method"], str(url),
                data=material["body_text"].encode("utf-8"),
                headers=headers,
                timeout=self.timeout,
                allow_redirects=False,  # §1.6: a 3xx is never followed
                stream=True,
            )
        except Exception as exc:
            # A transport failure is a terminal honest result, never a
            # reason to retry (§1.7) and never read as a target verdict.
            return self._blocked(request, "transport failed: %s"
                                 % type(exc).__name__)
        finally:
            if authenticated_permit is not None:
                try:
                    authenticated_permit.dispose()
                except Exception:
                    # Disposal must not replace the primary controlled
                    # result or expose implementation-specific error text.
                    pass
        try:
            with response:
                body = response.text[: self.max_body_preview]
                classification = None
                rationale = None
                if self.response_classifier is not None:
                    try:
                        verdict = self.response_classifier.classify(
                            response.status_code, dict(response.headers), body)
                        classification = getattr(verdict, "classification", None)
                        rationale = getattr(verdict, "rationale", None)
                    except Exception:
                        classification = None
                safe = {name: response.headers[name] for name in SAFE_HEADERS
                        if name in response.headers}
                evidence_collected: List[str] = [
                    "mutation %s on %s (test_input %s, parameter %s)"
                    % (material["method"], url, material["test_input_id"],
                       material["mutation_parameter"]),
                    "HTTP %s" % response.status_code,
                ]
                if classification is not None:
                    evidence_collected.append("classification: %s" % classification)
                result = EvidenceResult(
                    result_id="res-%s-%s" % (request.request_id,
                                             request.operation_category.value),
                    controlled_request_id=request.request_id,
                    bounded_plan_id=request.bounded_plan_id,
                    program_id=request.program_id,
                    operation_category=request.operation_category,
                    execution_rationale=request.execution_rationale,
                    status=EvidenceResultStatus.COMPLETED,
                    status_rationale=("mutation answered HTTP %s%s"
                                      % (response.status_code,
                                         ": %s" % rationale if rationale else "")),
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
                    evidence_references=[r.to_dict()
                                         for r in request.evidence_references],
                    authorized_scope_summary=request.authorized_scope_summary,
                    applicable_restrictions=request.applicable_restrictions,
                    test_parameters=dict(request.test_parameters),
                )
                # The classifier's verdict is retained as evidence, not as
                # a verdict: mutation evidence can never alone drive
                # CONFIRMED (trust separation, the GraphQL lesson).
                result._mutation_evidence = {  # type: ignore[attr-defined]
                    "http_status": response.status_code,
                    "body_preview": body,
                    "safe_headers": safe,
                    "classification": classification,
                    "mutation_method": material["method"],
                    "test_input_id": material["test_input_id"],
                    "mutation_parameter": material["mutation_parameter"],
                }
                return result, None
        except Exception as exc:
            return self._blocked(request, "evidence assembly failed: %s"
                                 % type(exc).__name__)
