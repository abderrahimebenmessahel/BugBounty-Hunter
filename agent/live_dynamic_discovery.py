"""Authorized bridge from Phase 22.1 discovery to the frozen Phase 31 path.

This module never creates a target, authorization, or controlled request.  A
human must supply a persisted executable live mission, one LiveAuthorization,
and an exact pre-approved canonical request for every URL that may be fetched.
Discovered-but-unapproved links remain observations only and are never fetched.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from agent.controlled_evidence import (
    BoundedDiscoveryInput, ControlledEvidenceExecutor, EvidenceResult,
    StructuredBodyObservations)
from agent.controlled_execution import ControlledResearchRequest
from agent.dynamic_discovery import (
    DynamicDiscoveryEngine, DynamicDiscoveryError, DiscoveryGraph,
    DiscoveryObservation, NavigationBudget, SessionContext,
)
from agent.live_authorization import LiveAuthorization
from agent.observed_link_consumer import persist_observed_links
from agent.observed_links import ObservedLinkSet, ObservedLinkStore
from agent.mission_execution_ledger import (
    MissionExecutionLedger, MissionExecutionLedgerError)
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import MissionState, MissionStateEnum, MissionProvenance

__all__ = ["LiveDynamicDiscoveryError", "LiveDiscoveryRun", "LiveDynamicDiscoveryRunner"]


class LiveDynamicDiscoveryError(ValueError):
    """Fail-closed rejection before a discovery request can be sent."""
    def __init__(self, message: str, *, transport_error_code: str = ""):
        self.transport_error_code = transport_error_code
        super().__init__(message)


@dataclass(frozen=True)
class LiveDiscoveryRun:
    session: SessionContext
    budget: dict
    observations: Tuple[DiscoveryObservation, ...]
    skipped_unapproved_urls: Tuple[str, ...]
    stopped: bool


class _AdapterResponse:
    """Minimal response shape consumed by DynamicDiscoveryEngine._read."""
    def __init__(self, status: int, headers: Dict[str, str], body: bytes):
        self.status_code, self.headers = status, headers
        self._body = body
    def iter_content(self, chunk_size=8192):
        yield self._body
    def close(self):
        return None


class LiveDynamicDiscoveryRunner:
    """Runs a bounded, pre-approved discovery graph through Phase 31 only."""
    def __init__(self, auth: LiveAuthorization, engine: DynamicDiscoveryEngine,
                 mission_state: MissionState, evidence_executor: ControlledEvidenceExecutor,
                 approved_requests: Tuple[ControlledResearchRequest, ...],
                 execution_ledger: MissionExecutionLedger,
                 *,
                 observed_link_store: Optional[ObservedLinkStore] = None,
                 scope_validator: Any = None):
        if not isinstance(auth, LiveAuthorization) or not isinstance(engine, DynamicDiscoveryEngine):
            raise LiveDynamicDiscoveryError("authorization and Phase 22.1 engine are required")
        if not isinstance(mission_state, MissionState) or mission_state.state is not MissionStateEnum.EXECUTABLE or mission_state.plan.provenance is not MissionProvenance.LIVE_REAL:
            raise LiveDynamicDiscoveryError("an executable persisted LIVE_REAL mission is required")
        if mission_state.plan.program_id != auth.program_id:
            raise LiveDynamicDiscoveryError("mission and authorization program mismatch")
        if not isinstance(evidence_executor, ControlledEvidenceExecutor):
            raise LiveDynamicDiscoveryError("canonical evidence executor is required")
        if not isinstance(execution_ledger, MissionExecutionLedger):
            raise LiveDynamicDiscoveryError("durable mission execution ledger is required")
        self.auth, self.engine, self.mission_state = auth, engine, mission_state
        self.executor = evidence_executor
        self.execution_ledger = execution_ledger
        self._live = LiveValidationRunner(auth)
        self._requests: Dict[str, ControlledResearchRequest] = {}
        for request in approved_requests:
            if not isinstance(request, ControlledResearchRequest):
                raise LiveDynamicDiscoveryError("approved_requests must be controlled requests")
            urls = [ref.source_value for ref in request.evidence_references
                    if ref.source_field in {"url", "endpoint", "asset"}]
            if len(urls) != 1 or urls[0] in self._requests:
                raise LiveDynamicDiscoveryError("each approved request must bind one unique exact URL")
            self._requests[urls[0]] = request
        if not self._requests:
            raise LiveDynamicDiscoveryError("at least one pre-approved seed request is required")
        # Phase 82B: opt-in durable observed-link sink.  Links this run observes
        # but may not fetch are otherwise returned only as bare, transient
        # strings (``skipped_unapproved_urls``) and are lost when the run object
        # is discarded -- the Phase 79B persistence gap in the live runner.
        #
        # Both collaborators are required together: a store without the LIVE
        # scope validator could only stamp records with an unprovable scope
        # binding, which is exactly the vacuity this phase exists to prevent.
        if (observed_link_store is None) != (scope_validator is None):
            raise LiveDynamicDiscoveryError(
                "durable observed-link persistence requires BOTH an "
                "ObservedLinkStore and the live scope validator")
        if observed_link_store is not None:
            if not isinstance(observed_link_store, ObservedLinkStore):
                raise LiveDynamicDiscoveryError(
                    "observed_link_store must be an ObservedLinkStore")
            if not hasattr(scope_validator, "match"):
                raise LiveDynamicDiscoveryError(
                    "scope_validator must expose match(program_id, hostname)")
            # PRE-FLIGHT, before any request can be made.  ScopeValidator.match
            # returns an empty snapshot fingerprint for semantics_version < 2,
            # and a record stamped with "" cannot later be distinguished from a
            # record of any other legacy scope -- every cross-scope replay would
            # compare "" == "" and pass.  Refuse here, where the operator sees
            # the reason, rather than mid-run.
            match = scope_validator.match(auth.program_id, auth.hostname)
            if match is None:
                raise LiveDynamicDiscoveryError(
                    "authorized hostname is outside the live scope; observed "
                    "links cannot be bound to a provable scope")
            fingerprint = getattr(match, "scope_snapshot_fingerprint", "")
            if not (isinstance(fingerprint, str) and len(fingerprint) == 64):
                raise LiveDynamicDiscoveryError(
                    "active scope has no snapshot fingerprint; durable observed "
                    "links would be unprovable (legacy scope semantics refused)")
        self._observed_link_store = observed_link_store
        self._scope_validator = scope_validator
        self._pending_observations: list = []
        self.persisted_observed_links: Tuple[ObservedLinkSet, ...] = ()

    def stop(self, rationale: str) -> None:
        self._live.stop(rationale)

    def run(self, *, session_id: str, principal_id: str, seed_url: str) -> LiveDiscoveryRun:
        if seed_url not in self._requests:
            raise LiveDynamicDiscoveryError("seed URL lacks an exact pre-approved request")
        if (self.engine._lifecycle_policy.max_session_requests
                > self.auth.max_requests):
            raise LiveDynamicDiscoveryError("discovery request bound exceeds live authorization budget")
        # Supply a transport that reaches the network only through Phase 31.
        self.engine._transport = self._canonical_transport
        self._pending_observations = []
        ctx, budget, graph = self.engine.create_session(session_id, self.auth.program_id, principal_id)
        ctx = self.engine.bind_session(ctx); self.engine.activate_session(ctx)
        skipped, queue, seen = [], [(seed_url, "seed", 0, "")], set()
        try:
            while queue and not self._live.emergency_stopped:
                url, kind, depth, parent = queue.pop(0)
                if url in seen:
                    continue
                if url not in self._requests:
                    skipped.append(url); continue
                seen.add(url)
                observation, decision = self.engine.navigate(ctx, budget, graph, url, transition_type=kind, depth=depth, from_key=parent)
                if not decision.allowed or observation is None:
                    continue
                parent_key = f"{observation.method} {observation.normalized_url}"
                for link in observation.discovered_links:
                    # A link is data, not permission.  Only an independently
                    # approved exact URL can be scheduled.
                    if link.url in self._requests and link.url not in seen:
                        queue.append((link.url, "link", observation.depth + 1, parent_key))
                    elif link.url not in self._requests:
                        skipped.append(link.url)
        finally:
            self.engine.dispose_session(ctx)
        # Outside the engine's transport boundary, so a refusal is visible to
        # the operator rather than flattened into a transport-error code.
        self._drain_observed_links()
        return LiveDiscoveryRun(ctx, budget.snapshot(), self.engine.observations,
                                tuple(sorted(set(skipped))), self._live.emergency_stopped)

    def _canonical_transport(self, url: str, **_kwargs) -> _AdapterResponse:
        request = self._requests.get(url)
        if request is None:
            raise DynamicDiscoveryError("no exact human-approved controlled request for URL")
        try:
            self.execution_ledger.claim(self.mission_state, self.auth, request)
        except MissionExecutionLedgerError as exc:
            raise LiveDynamicDiscoveryError(
                "mission execution ledger rejected request",
                transport_error_code=exc.reason_code) from exc
        status, _record, _audit = self._live.run(
            url, "GET", mission_state=self.mission_state,
            controlled_request=request, evidence_executor=self.executor)
        if status != LiveValidationStatus.VERIFIED_LIVE.value:
            raise DynamicDiscoveryError("canonical execution produced no discovery input")
        result: Optional[EvidenceResult] = self.executor.last_evidence_result
        if result is None:
            raise DynamicDiscoveryError("canonical execution produced no evidence result")
        bound_result: Optional[EvidenceResult] = None
        try:
            digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
            bound_result = self.executor.bind_discovery_input(
                result, request, mission_id=self.mission_state.plan.mission_id,
                authorization_id=self.auth.auth_id, source_url_digest=digest)
            carrier = self.executor.consume_discovery_input(
                bound_result, request, mission_id=self.mission_state.plan.mission_id,
                authorization_id=self.auth.auth_id, source_url_digest=digest)
            response = self._response_from_evidence(bound_result, carrier)
            self._stage_observed_links(url, carrier)
            return response
        finally:
            self.executor.discard_discovery_input(bound_result or result)

    def _stage_observed_links(
        self, url: str, carrier: BoundedDiscoveryInput,
    ) -> None:
        """Decompose the already-consumed carrier into the SAFE structure only.

        Deliberately performs no disk write and reaches no security verdict.
        This runs inside the engine's transport boundary, and
        ``DynamicDiscoveryEngine._fetch`` converts ANY exception raised by a
        transport into an opaque ``__transport_error__`` code.  A refusal raised
        here would therefore be HIDDEN from the operator and would also turn an
        otherwise-successful navigation into a failed one.  Enforcement happens
        in ``_drain_observed_links``, outside that boundary.

        No transport and no refetch: this re-reads the SAME in-memory carrier
        that was already bound and lawfully consumed above, through the SAME
        pre-existing safe extractor the rest of the pipeline uses, so it is not
        a second crawler and cannot widen what was fetched.
        ``StructuredBodyObservations`` structurally has no field for body
        text/bytes, so staging retains no raw response material.
        """
        if self._observed_link_store is None:
            return
        # Import only the pre-existing safe extractor; it exposes no network
        # operation and its output structurally excludes raw response data.
        from agent.dynamic_discovery import SafeObservationExtractor
        body = carrier.body_prefix.decode("utf-8", errors="replace")
        try:
            extractor = SafeObservationExtractor()
            origin_host = (urlsplit(url).hostname or "").lower()
            structured = StructuredBodyObservations(
                source_result_id=carrier.source_result_id,
                controlled_request_id=carrier.controlled_request_id,
                bounded_plan_id=carrier.bounded_plan_id,
                program_id=carrier.program_id,
                mission_id=carrier.mission_id,
                authorization_id=carrier.authorization_id,
                source_url_digest=carrier.source_url_digest,
                links=tuple(extractor.extract_links(body, url, origin_host)),
                xhr_references=tuple(
                    extractor.extract_xhr_references(body, url, origin_host)))
        finally:
            # Do not retain a decoded raw body beyond this local decomposition.
            del body
        self._pending_observations.append((url, structured))

    def _drain_observed_links(self) -> None:
        """Persist staged observations OUTSIDE the engine's transport boundary.

        Fail-closed and VISIBLE: an ``ObservedLinkConsumerError`` here
        propagates out of ``run`` to the operator instead of being flattened
        into a transport-error code.  Nothing untruthful is written -- the
        active program comes from the LIVE authorization and the scope
        fingerprint is derived by ``persist_observed_links`` from the LIVE scope
        validator, never from the record being written.

        Persisting grants nothing.  OBSERVED LINK != AUTHORIZATION: a link
        without its own human-approved exact request stays unapproved and is
        still reported in ``skipped_unapproved_urls``; recording it only means
        the human can review it later instead of losing it with this run.
        """
        pending, self._pending_observations = self._pending_observations, []
        for url, structured in pending:
            link_set = persist_observed_links(
                structured,
                source_result_digest=hashlib.sha256(
                    structured.source_result_id.encode("utf-8")).hexdigest(),
                source_url=url,
                # The ACTIVE program, taken from the live authorization -- not
                # from the record being written.  Passing structured.program_id
                # here would compare a value against itself.
                program_id=self.auth.program_id,
                scope_validator=self._scope_validator,
                store=self._observed_link_store)
            self.persisted_observed_links += (link_set,)

    @staticmethod
    def _response_from_evidence(
        result: EvidenceResult, carrier: BoundedDiscoveryInput,
    ) -> _AdapterResponse:
        """Adapt only the already-consumed in-memory carrier, never preview text."""
        status, headers = 0, {}
        for line in result.evidence_collected:
            if line.startswith("GET ") and " -> " in line:
                try: status = int(line.rsplit(" -> ", 1)[1])
                except ValueError: pass
            elif ": " in line:
                key, value = line.split(": ", 1)
                if key in {"Content-Type", "Content-Length", "Server", "Location"}:
                    headers[key] = value
        return _AdapterResponse(status, headers, carrier.body_prefix)
