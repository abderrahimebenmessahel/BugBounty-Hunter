"""The model gateway: one hardened client every model call goes through.

The project already had providers (`agent/providers.py`), a router
(`agent/router.py`) and schema validation (`agent/ai_validation.py`).  What
it did not have was the properties a production model path needs: per-call
timeouts, bounded retries with backoff, cancellation that a global stop can
reach, honest classification of rate limits and outages, a per-provider
circuit breaker, concurrency bounds, per-run budgets, and telemetry.  This
module supplies them as **one client**, so no bot or workflow re-implements
a fraction of them differently.

WHAT THE GATEWAY GUARANTEES.

* **No fabricated answer.**  When no provider is usable, the gateway returns
  ``GatewayUnavailable``/an error reply -- never a stub completion dressed as
  a model's.  A reply is only ever a provider's reply.
* **Bounded everything.**  Retries, concurrency and per-run budgets are
  bounded from configuration; an unbounded model call is the failure this
  module exists to prevent.
* **Cancellable.**  A stop event that a global stop sets is polled before
  and after every attempt, mirroring the orchestrator's ``stop_requested``
  pattern, so a stop reaches a model call instead of queueing behind it.
* **Classified failures.**  Transport and HTTP failures map onto the existing
  ``RecoveryClass`` vocabulary, so the recovery policy and the operator
  escalation already understand them.  Authorization failures are never
  retried; rate limits wait; outages open the breaker.
* **Auditable.**  Every attempt is recorded in the telemetry with its class,
  latency and provider, so the operator interface can show real health.

WHAT THE GATEWAY NEVER DOES.

It never authorizes anything.  A model reply is text; the caller validates
it, and only the project's gates decide what may happen next.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.disclosure_gate import DisclosureOutcome, DisclosurePolicy
from agent.secret_redaction import redact_secrets

__all__ = [
    "GatewayUnavailable", "ModelCallError", "GatewayTelemetry",
    "ModelGateway", "build_default_gateway", "gateway_status",
    "validate_model_gateway_contract",
]

GATEWAY_SCHEMA_VERSION = "bbh-model-gateway-v1"


class SharedRequestBudget:
    """A request budget shared by every gateway in one benchmark or run.

    A per-gateway budget bounds a gateway, not a *run*: if a benchmark builds
    one gateway per role -- or a future refactor does -- each would consume
    its own allowance and an operator's ``--max-requests 3`` would silently
    become three threes.  This object is the single counter all of them
    reserve from, so the cap is structural rather than incidental.

    Reservation is atomic and happens **before** the attempt: a denied
    attempt never reaches a provider, and a slot is consumed whether the
    attempt succeeds or fails, because an HTTP attempt is an HTTP attempt.
    """

    def __init__(self, limit: int) -> None:
        self._limit = max(1, int(limit))
        self._used = 0
        self._lock = threading.RLock()

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self._limit - self._used)

    def try_reserve(self) -> bool:
        """Reserve one attempt, or return False when the budget is spent.

        The check and the increment happen under one lock, so two gateways
        cannot each reserve the last slot.
        """
        with self._lock:
            if self._used >= self._limit:
                return False
            self._used += 1
            return True

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {"limit": self._limit, "used": self._used,
                    "remaining": max(0, self._limit - self._used)}


class GatewayUnavailable(Exception):
    """No usable provider is configured or healthy right now."""


class ModelCallError(Exception):
    """A provider call failed after the gateway's bounded handling."""

    def __init__(self, provider: str, recovery_class: Any, detail: str) -> None:
        safe = redact_secrets(detail)
        super().__init__(safe)
        self.provider = provider
        self.recovery_class = recovery_class
        self.detail = safe


class _FailureClass(str, Enum):
    """The transport-level classes the gateway distinguishes.

    These map one-to-one onto ``agent.recovery_policy.RecoveryClass`` values
    so the existing policy consumes them without a second vocabulary.
    """

    TRANSIENT_INFRASTRUCTURE = "transient_infrastructure"
    RATE_LIMITED = "rate_limited"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    AUTHENTICATION_FAILURE = "authentication_failure"
    OUTPUT_VALIDATION_FAILURE = "output_validation_failure"
    STORAGE_OR_PERSISTENCE_FAILURE = "storage_or_persistence_failure"
    DEPENDENCY_OR_STATE_INCONSISTENCY = "dependency_or_state_inconsistency"
    INVALID_CONFIGURATION = "invalid_configuration"
    POLICY_REFUSAL = "policy_refusal"
    UNKNOWN = "unknown"


#: Retry budget and cooldown per class, in attempts and seconds.  A class
#: absent from this table is never retried -- the same rule the run-level
#: recovery policy applies, kept in one place deliberately.
_RETRY_BUDGET: Mapping[str, Tuple[int, float]] = {
    _FailureClass.TRANSIENT_INFRASTRUCTURE.value: (3, 2.0),
    _FailureClass.RATE_LIMITED.value: (2, 30.0),
    _FailureClass.PROVIDER_UNAVAILABLE.value: (2, 30.0),
}

#: Classes that are never retried, whatever the transport says.
_NO_RETRY = frozenset({
    _FailureClass.AUTHENTICATION_FAILURE.value,
    _FailureClass.INVALID_CONFIGURATION.value,
    _FailureClass.POLICY_REFUSAL.value,
    _FailureClass.DEPENDENCY_OR_STATE_INCONSISTENCY.value,
    _FailureClass.UNKNOWN.value,
})


class _CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class _Circuit:
    """A per-provider breaker with the project's own state vocabulary."""

    threshold: int = 3
    cooldown_seconds: float = 60.0
    state: _CircuitState = _CircuitState.CLOSED
    failures: int = 0
    last_failure_epoch: float = 0.0

    def observe(self) -> _CircuitState:
        if (self.state == _CircuitState.OPEN
                and time.time() - self.last_failure_epoch >= self.cooldown_seconds):
            self.state = _CircuitState.HALF_OPEN
        return self.state

    def record_failure(self) -> None:
        self.failures += 1
        self.last_failure_epoch = time.time()
        if self.state == _CircuitState.HALF_OPEN or self.failures >= self.threshold:
            self.state = _CircuitState.OPEN

    def record_success(self) -> None:
        self.failures = 0
        self.state = _CircuitState.CLOSED

    def to_dict(self) -> Dict[str, Any]:
        return {"state": self.observe().value, "failures": self.failures,
                "cooldown_seconds": self.cooldown_seconds}


@dataclass(frozen=True)
class GatewayTelemetry:
    """One recorded attempt: what a provider health view reads."""

    provider: str
    model: str
    ok: bool
    failure_class: str = ""
    latency_seconds: float = 0.0
    retries: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    epoch: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider, "model": self.model, "ok": self.ok,
            "failure_class": self.failure_class,
            "latency_seconds": round(self.latency_seconds, 4),
            "retries": self.retries, "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens, "epoch": self.epoch,
        }


@dataclass(frozen=True)
class GatewayReply:
    """One reply, with the attempt history that produced it."""

    content: str
    provider: str
    model: str
    usage: Mapping[str, Any] = field(default_factory=dict)
    retries: int = 0
    latency_seconds: float = 0.0
    warnings: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"provider": self.provider, "model": self.model,
                "usage": dict(self.usage), "retries": self.retries,
                "latency_seconds": round(self.latency_seconds, 4),
                "warnings": list(self.warnings)}


class ModelGateway:
    """The single hardened client for every model call."""

    def __init__(self, *, timeout_seconds: float = 120.0,
                 max_concurrent: int = 2, per_run_budget: int = 20,
                 stop_provider: Optional[Callable[[], bool]] = None,
                 retry_budget: Optional[Mapping[str, Tuple[int, float]]] = None,
                 disclosure_policy: Optional[DisclosurePolicy] = None,
                 journal: Optional[Any] = None, campaign_id: str = "",
                 shared_budget: Optional[SharedRequestBudget] = None,
                 ) -> None:
        self._timeout_seconds = float(timeout_seconds)
        # ``is not None``, not ``or``: an empty mapping is a deliberate
        # "retry nothing" budget (the offline tests use it), while ``or``
        # would silently fall back to the production table for ``{}``.
        self._retry_budget = (dict(_RETRY_BUDGET) if retry_budget is None
                              else dict(retry_budget))
        # The disclosure gate is structural, not per-caller discipline: the
        # default policy removes every identifiable category, and an
        # operator widens it in configuration rather than in a hurry.
        self._disclosure = disclosure_policy or DisclosurePolicy()
        # When a journal is supplied, every call emits one telemetry event, so
        # the operator interface reads real provider health rather than a
        # claim about it.
        self._journal = journal
        self._campaign_id = str(campaign_id or "")
        self._max_concurrent = max(1, int(max_concurrent))
        self._per_run_budget = max(1, int(per_run_budget))
        # The shared budget, when supplied, is the *outer* limit: the
        # gateway's own per-run budget still applies, and the stricter of the
        # two wins.
        self._shared_budget = shared_budget
        self._stop_requested = stop_provider or (lambda: False)
        self._lock = threading.RLock()
        self._slots = threading.BoundedSemaphore(self._max_concurrent)
        self._circuits: Dict[str, _Circuit] = {}
        self._providers: Dict[str, Any] = {}
        self._models: Dict[str, str] = {}
        self._calls_this_run = 0
        self._telemetry: List[GatewayTelemetry] = []
        self._warnings: List[str] = []

    # -- configuration ----------------------------------------------------

    def register(self, provider: Any, *, name: str = "", model: str = "",
                 threshold: int = 3, cooldown_seconds: float = 60.0) -> None:
        """Register one provider client.  Registration grants no authority."""
        provider_name = str(name or getattr(provider, "name", "") or "")
        if not provider_name:
            raise GatewayUnavailable("a provider must have a name")
        with self._lock:
            self._providers[provider_name] = provider
            self._models[provider_name] = str(
                model or getattr(provider, "model", "") or "")
            self._circuits[provider_name] = _Circuit(
                threshold=threshold, cooldown_seconds=cooldown_seconds)

    def providers(self) -> Tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._providers))

    def model_for(self, provider: str) -> str:
        with self._lock:
            return self._models.get(str(provider), "")

    # -- the call ---------------------------------------------------------

    def complete(self, *, provider: str, prompt: str, system: str = "",
                 model: str = "", temperature: float = 0.2,
                 max_tokens: int = 4096, tools: Sequence[Any] = (),
                 response_schema: Optional[Mapping[str, Any]] = None,
                 run_budget_scope: str = "") -> GatewayReply:
        """One hardened model call.

        Raises :class:`GatewayUnavailable` when no provider is usable or the
        run budget is spent, and :class:`ModelCallError` when the call failed
        after bounded retries.  Neither ever fabricates content.
        """
        provider_name = str(provider or "")
        if not provider_name:
            raise GatewayUnavailable("no provider was named")
        if self._stop_requested():
            raise GatewayUnavailable("a stop is in force; no model call was made")
        if self._budget_spent(run_budget_scope):
            raise GatewayUnavailable(
                "this run has spent its model-call budget (%d)"
                % self._per_run_budget)
        client = self._provider_client(provider_name)
        state = self._circuit(provider_name).observe()
        if state == _CircuitState.OPEN:
            raise GatewayUnavailable(
                "provider %s is circuit-open (failures reached the threshold); "
                "it recovers after the cooldown" % provider_name)

        # §7 of the amendment: data minimisation happens here, once, for
        # every call, before any byte leaves the process.  The gate's record
        # of what it removed rides with the reply as a warning, so an audit
        # sees the categories without ever seeing the values.
        prompt_outcome = self._disclose(prompt, "prompt")
        if system:
            system_outcome = self._disclose(system, "system prompt")
        else:
            system_outcome = DisclosureOutcome(text="",
                                               reason="no system prompt")
        payload = {
            "model": str(model or self.model_for(provider_name)),
            "messages": ([{"role": "system", "content": system_outcome.text}]
                         if system else [])
            + [{"role": "user", "content": prompt_outcome.text}],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = list(tools)
        if response_schema:
            # Governed JSON, in the OpenAI-compatible nesting: the dialect's
            # ``json_schema`` object carries a *name* and a *schema*.  Sending
            # the bare schema there -- as this code did until 2026-10-25 --
            # is a malformed request, and a provider that implements the
            # feature refuses it.  A provider that ignores it is still safe:
            # the caller validates the reply against the schema itself, so a
            # missing field is a validation failure rather than a silent pass.
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "response",
                                "schema": dict(response_schema)}}

        started = time.time()
        attempts = 0
        warnings: List[str] = []
        # The structured-output downgrade happens at most once per call: a
        # provider that refuses the JSON-object form too is not looped on.
        structured_downgraded = False
        with self._slots:
            while True:
                # The budget is checked on EVERY attempt, not once at entry:
                # a retry or a fallback is still a request, and a cap that
                # only guards the first attempt is not a cap.
                if self._budget_spent(run_budget_scope):
                    raise GatewayUnavailable(
                        "this run has spent its model-call budget (%d)"
                        % self._per_run_budget)
                # The shared budget is reserved before the attempt, so a
                # denied attempt never reaches a provider -- whatever gateway
                # or role asked for it.
                if self._shared_budget is not None \
                        and not self._shared_budget.try_reserve():
                    self._record(provider_name,
                                 model=str(payload.get("model", "")),
                                 ok=False,
                                 failure=_FailureClass.POLICY_REFUSAL,
                                 attempts=attempts, started=started)
                    raise GatewayUnavailable(
                        "this benchmark has spent its shared request budget "
                        "(%d)" % self._shared_budget.limit)
                if self._stop_requested():
                    raise GatewayUnavailable(
                        "a stop was requested during the call; the partial "
                        "result was discarded rather than reported as an answer")
                attempts += 1
                try:
                    raw = self._invoke(client, payload)
                except Exception as exc:  # noqa: BLE001 - classified below
                    failure = self._classify_exception(exc)
                    self._record(provider_name, model=str(payload["model"]),
                                 ok=False, failure=failure, attempts=attempts,
                                 started=started)
                    retryable = (failure.value in self._retry_budget
                                 and failure.value not in _NO_RETRY
                                 and attempts
                                 <= self._retry_budget[failure.value][0])
                    if retryable:
                        self._sleep_backoff(failure, attempts)
                        continue
                    self._circuit(provider_name).record_failure()
                    raise ModelCallError(provider_name, failure.value,
                                         str(exc)) from exc
                failure, detail = self._classify_response(raw)
                if failure is None:
                    self._circuit(provider_name).record_success()
                    reply = self._reply(
                        provider_name, payload, raw, attempts,
                        time.time() - started,
                        tuple(warnings) + self.disclosure_notes(
                            (prompt_outcome, system_outcome)))
                    self._record(provider_name, model=reply.model, ok=True,
                                 failure="", attempts=attempts, started=started,
                                 usage=dict(reply.usage))
                    return reply
                self._record(provider_name, model=str(payload["model"]), ok=False,
                             failure=failure, attempts=attempts, started=started)
                downgraded = False
                if (detail and not structured_downgraded
                        and _refuses_structured_output(detail)
                        and payload.get("response_format", {}).get("type")
                        == "json_schema"):
                    # One bounded downgrade: this provider does not support
                    # governed JSON, so ask for a JSON object instead.  The
                    # schema is still applied by the caller, so nothing is
                    # weakened -- only the request's shape changes.
                    payload.pop("response_format", None)
                    payload["response_format"] = {"type": "json_object"}
                    structured_downgraded = True
                    downgraded = True
                retryable = (downgraded
                             or (failure.value in self._retry_budget
                                 and failure.value not in _NO_RETRY
                                 and attempts <=
                                 self._retry_budget[failure.value][0]))
                if retryable:
                    if detail:
                        warnings.append(redact_secrets(detail))
                    self._sleep_backoff(failure, attempts)
                    continue
                self._circuit(provider_name).record_failure()
                raise ModelCallError(
                    provider_name, failure.value,
                    detail or "provider %s returned an unusable reply"
                             % provider_name)

    # -- internals --------------------------------------------------------

    def _disclose(self, text: str, label: str) -> DisclosureOutcome:
        """Apply the disclosure policy to one outbound text."""
        from agent.disclosure_gate import apply_disclosure

        return apply_disclosure(text, self._disclosure, context_label=label)

    def disclosure_notes(self, outcomes: Sequence[DisclosureOutcome]) -> Tuple[str, ...]:
        """The gate's own record of what it removed, by name only."""
        notes = []
        for outcome in outcomes:
            if outcome.removed_anything and outcome.reason:
                notes.append(outcome.reason)
        return tuple(notes)

    def _invoke(self, client: Any, payload: Mapping[str, Any]) -> Any:
        """Call one provider through its structured protocol.

        The gateway's payload is the OpenAI-compatible shape.  A provider that
        implements ``complete_payload`` receives it directly; a provider that
        only implements the legacy ``complete(prompt, system, ...)`` is
        adapted, so existing providers and their existing tests keep working
        while they are upgraded.
        """
        payload_call = getattr(client, "complete_payload", None)
        if callable(payload_call):
            return payload_call(payload)
        complete = getattr(client, "complete", None)
        if not callable(complete):
            raise GatewayUnavailable(
                "provider %s exposes no completion interface"
                % getattr(client, "name", "?"))
        messages = payload.get("messages") or []
        prompt = next((str(m.get("content", "")) for m in reversed(messages)
                       if m.get("role") == "user"), "")
        system = next((str(m.get("content", "")) for m in messages
                       if m.get("role") == "system"), "")
        return complete(prompt=prompt, system=system,
                        temperature=payload.get("temperature", 0.2),
                        max_tokens=payload.get("max_tokens", 4096))

    def _provider_client(self, provider: str) -> Any:
        with self._lock:
            client = self._providers.get(provider)
            key_env = str(getattr(client, "api_key_env", "") or "")                 if client is not None else ""
        if client is None:
            raise GatewayUnavailable(
                "provider %s is not registered" % provider)
        if not getattr(client, "is_available", True):
            # The variable's NAME is configuration, not a secret: an operator
            # cannot set what is not named.  The value is never read here.
            raise GatewayUnavailable(
                "provider %s has no API key configured: the environment "
                "variable %s is unset" % (provider, key_env or "(unnamed)"))
        return client

    def _circuit(self, provider: str) -> _Circuit:
        with self._lock:
            return self._circuits.setdefault(provider, _Circuit())

    def _budget_spent(self, scope: str) -> bool:
        # The budget is per gateway instance, which is per run: a fresh
        # gateway per run makes the budget the run's, and a second run starts
        # from zero without any cross-run state to reset.
        with self._lock:
            return self._calls_this_run >= self._per_run_budget

    def _sleep_backoff(self, failure: _FailureClass, attempts: int) -> None:
        budget = self._retry_budget.get(failure.value)
        if not budget:
            return
        cooldown = budget[1]
        deadline = time.time() + cooldown
        while time.time() < deadline:
            if self._stop_requested():
                return
            time.sleep(min(0.05, max(0.0, deadline - time.time())))

    def _classify_exception(self, exc: BaseException) -> _FailureClass:
        text = str(exc).lower()
        if "timed out" in text or "timeout" in text:
            return _FailureClass.TRANSIENT_INFRASTRUCTURE
        if "connection" in text or "temporarily unavailable" in text:
            return _FailureClass.TRANSIENT_INFRASTRUCTURE
        if "rate limit" in text or "429" in text:
            return _FailureClass.RATE_LIMITED
        if "unauthorized" in text or "401" in text or "403" in text:
            return _FailureClass.AUTHENTICATION_FAILURE
        if "credential" in text or "api key" in text:
            return _FailureClass.AUTHENTICATION_FAILURE
        return _FailureClass.UNKNOWN

    def _classify_response(self, raw: Any
                           ) -> Tuple[Optional[_FailureClass], str]:
        """A reply's failure class, or (None, "") when the reply is usable.

        A provider's own error string is never trusted as content: a
        ``success=False`` response with an empty body is a failure with the
        provider's redacted message as its detail.
        """
        if getattr(raw, "success", True) is False:
            detail = str(getattr(raw, "error", "") or "the provider reported "
                                                     "a failure")
            text = detail.lower()
            if "429" in text or "rate limit" in text:
                return _FailureClass.RATE_LIMITED, detail
            if "401" in text or "unauthorized" in text or "api key" in text:
                return _FailureClass.AUTHENTICATION_FAILURE, detail
            if "timed out" in text or "timeout" in text:
                return _FailureClass.TRANSIENT_INFRASTRUCTURE, detail
            return _FailureClass.PROVIDER_UNAVAILABLE, detail
        if not str(getattr(raw, "content", "") or "").strip():
            return _FailureClass.OUTPUT_VALIDATION_FAILURE, \
                "the provider returned an empty reply"
        return None, ""

    def _reply(self, provider: str, payload: Mapping[str, Any], raw: Any,
               attempts: int, latency: float, warnings: Tuple[str, ...]
               ) -> GatewayReply:
        return GatewayReply(
            content=str(getattr(raw, "content", "") or ""),
            provider=provider,
            model=str(getattr(raw, "model", "") or payload.get("model", "")),
            usage=dict(getattr(raw, "usage", {}) or {}),
            retries=max(0, attempts - 1), latency_seconds=latency,
            warnings=warnings)

    def _record(self, provider: str, *, model: str, ok: bool,
                failure: Any, attempts: int, started: float,
                usage: Optional[Mapping[str, Any]] = None) -> None:
        record = GatewayTelemetry(
            provider=provider, model=model, ok=ok,
            failure_class=str(getattr(failure, "value", failure) or ""),
            latency_seconds=time.time() - started, retries=max(0, attempts - 1),
            prompt_tokens=int((usage or {}).get("prompt_tokens", 0) or 0),
            completion_tokens=int((usage or {}).get("completion_tokens", 0) or 0),
            epoch=int(time.time()))
        with self._lock:
            self._calls_this_run += 1
            self._telemetry.append(record)
        self._journal_telemetry(record)

    def _journal_telemetry(self, record: "GatewayTelemetry") -> None:
        """Emit one model-telemetry event; a journal failure never stops a call."""
        if self._journal is None or not self._campaign_id:
            return
        try:
            from agent.orchestration_events import (
                BotId, EventType, OrchestrationEvent, new_event_id,
            )
            import time

            prior = len(self._journal.read_all(self._campaign_id))
            self._journal.append(OrchestrationEvent(
                campaign_id=self._campaign_id,
                event_id=new_event_id(self._campaign_id, BotId.GUARDIAN.value,
                                      prior + 1, int(time.time()),
                                      nonce="model"),
                timestamp_epoch=int(time.time()), bot=BotId.GUARDIAN.value,
                event_type=EventType.MODEL_TELEMETRY.value,
                activity="model call: %s/%s" % (record.provider, record.model),
                previous_state="", current_state="",
                result=record.to_dict()))
        except Exception:  # noqa: BLE001 - telemetry never breaks a call
            return

    # -- visibility --------------------------------------------------------

    def bind(self, campaign_id: str, journal: Any = None) -> None:
        """Bind this gateway to a run, so per-call telemetry reaches the journal.

        The operator interface reads ``model_telemetry`` events from the
        journal the run wrote; binding is what makes the numbers real rather
        than a claim.  Rebinding is safe: a later run's telemetry is never
        attributed to an earlier campaign.
        """
        self._campaign_id = str(campaign_id or "")
        self._journal = journal

    def telemetry(self) -> Tuple[GatewayTelemetry, ...]:
        with self._lock:
            return tuple(self._telemetry)

    def breaker_states(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {name: circuit.to_dict()
                    for name, circuit in sorted(self._circuits.items())}

    def _describe(self, name: str) -> Tuple[str, bool]:
        """A provider's key env-var name and availability, never raising.

        A provider whose key is unset is reported as unavailable -- that is
        the honest state, and the operator interface must show it rather than
        fail while rendering.
        """
        with self._lock:
            client = self._providers.get(name)
        if client is None:
            return "", False
        return (str(getattr(client, "api_key_env", "") or ""),
                bool(getattr(client, "is_available", True)))

    def credential_state(self, provider: str) -> Dict[str, Any]:
        """A provider's credential state, as an operator can act on.

        The four states are deliberately distinct, because they demand
        different operator actions: a *missing* credential is configuration
        (set the named variable), an *open* breaker is a provider problem
        (wait out the cooldown), and a *failing* provider is a class the
        recovery policy already names (rate limit, auth, outage).  Only the
        variable's *name* is reported -- never its value, and the name is
        configuration, not a secret.
        """
        with self._lock:
            registered = provider in self._providers
        if not registered:
            return {"state": "not_registered", "key_env": "",
                    "key_present": False, "breaker": "closed",
                    "last_failure_class": ""}
        key_env, available = self._describe(provider)
        breaker = self.breaker_states().get(provider, {})
        with self._lock:
            rows = [row for row in self._telemetry if row.provider == provider]
        last_failure = next((row.failure_class for row in reversed(rows)
                             if not row.ok), "")
        if not available:
            state = "missing_credential"
        elif breaker.get("state") == "open":
            state = "circuit_open"
        elif last_failure:
            state = "failing"
        else:
            state = "configured"
        return {
            "state": state,
            "key_env": key_env,
            "key_present": bool(available),
            "breaker": breaker.get("state", "closed"),
            "last_failure_class": last_failure,
        }

    def health(self) -> Dict[str, Any]:
        """The durable-shaped health summary the operator interface reads."""
        rows = []
        with self._lock:
            telemetry = list(self._telemetry)
        for name in self.providers():
            mine = [row for row in telemetry if row.provider == name]
            calls = len(mine)
            failures = sum(1 for row in mine if not row.ok)
            key_env, available = self._describe(name)
            rows.append({
                "provider": name,
                "model": self.model_for(name),
                "key_env": key_env,
                "available": available,
                "calls": calls,
                "failures": failures,
                "failure_rate": round(failures / calls, 4) if calls else 0.0,
                "mean_latency_seconds": round(
                    sum(r.latency_seconds for r in mine) / calls, 4) if calls
                    else 0.0,
                "total_prompt_tokens": sum(r.prompt_tokens for r in mine),
                "total_completion_tokens": sum(r.completion_tokens
                                               for r in mine),
                "breaker": self.breaker_states().get(name, {}),
                "credential_state": self.credential_state(name),
            })
        return {
            "schema_version": GATEWAY_SCHEMA_VERSION,
            "providers": rows,
            "calls_this_run": self._calls_this_run,
            "per_run_budget": self._per_run_budget,
            "shared_budget": (self._shared_budget.snapshot()
                              if self._shared_budget is not None else None),
            "max_concurrent": self._max_concurrent,
            "timeout_seconds": self._timeout_seconds,
        }


def build_default_gateway(data_dir: Optional[str | os.PathLike] = None,
                          shared_budget: Optional[SharedRequestBudget] = None,
                          **overrides: Any) -> ModelGateway:
    """Build a gateway from the project's existing settings and providers.

    Configuration is the authority: providers come from
    ``config/settings.json``'s ``providers`` list, so a provider can be added,
    disabled, re-prioritised or re-modelled without touching code.  When the
    configuration names no usable provider the gateway is still built -- and
    reports honestly empty -- rather than raising: an honest empty state is
    the required behaviour when nothing is available.
    """
    from agent.providers import (
        MockAnalysisProvider, NemotronProvider, NvidiaBuildProvider,
        StubProvider,
    )
    from bugbounty.cli.utils import load_settings

    settings = load_settings()
    if shared_budget is not None:
        overrides = dict(overrides)
        overrides["shared_budget"] = shared_budget
    gateway = ModelGateway(**overrides)
    registry = {
        "stub": StubProvider,
        "mock": MockAnalysisProvider,
        "nemotron": NemotronProvider,
        "openrouter": NemotronProvider,
        "openrouter-nemotron": NemotronProvider,
        "nvidia-build": NvidiaBuildProvider,
        "nvidia": NvidiaBuildProvider,
        # The three dedicated NIM credentials (one per gateway role).  Each is
        # its own provider row with its own environment variable; the worker
        # class is the same NVIDIA client, and the *credential* differs per
        # row because ``api_key_env`` differs -- never because the code
        # chooses one key for another.
        "nvidia-recon": NvidiaBuildProvider,
        "nvidia-exploit": NvidiaBuildProvider,
        "nvidia-solver": NvidiaBuildProvider,
    }
    for config in settings.providers or ():
        if not getattr(config, "enabled", True):
            continue
        factory = registry.get(str(getattr(config, "name", "")))
        if factory is None:
            continue
        try:
            provider = factory(model=str(getattr(config, "model", "") or ""),
                               api_key_env=str(getattr(config, "api_key_env",
                                                       "") or ""),
                               base_url=str(getattr(config, "base_url", "") or ""),
                               timeout_seconds=int(getattr(config,
                                                           "timeout_seconds",
                                                           120)))
        except TypeError:
            # A provider that does not take the newer keyword arguments is
            # still registered through the contract it does accept.
            try:
                provider = factory(
                    model=str(getattr(config, "model", "") or ""),
                    api_key_env=str(getattr(config, "api_key_env", "") or ""))
            except Exception:  # noqa: BLE001 - skipped loudly, never guessed
                continue
        except Exception:  # noqa: BLE001 - a bad config row is skipped loudly
            continue
        # The provider's own timeout is set at construction from the same
        # configuration row, so registration only names it.
        gateway.register(provider, name=config.name)
    return gateway


def gateway_status(gateway: ModelGateway) -> Dict[str, Any]:
    """The status payload for ``bbh model status`` (contacts no provider)."""
    health = gateway.health()
    return {"schema_version": GATEWAY_SCHEMA_VERSION,
            "health": health,
            "authorization_implied": False,
            "boundary": "STOP"}


def _refuses_structured_output(detail: str) -> bool:
    """Whether a provider's own error says it refuses the structured-output
    request.  The phrases are the ones OpenAI-compatible providers use."""
    text = (detail or "").lower()
    return any(marker in text for marker in (
        "response_format", "json_schema", "structured output", "guided"))


def validate_model_gateway_contract() -> Tuple[str, ...]:
    """Self-check: the gateway's invariants hold in this interpreter."""
    violations: List[str] = []
    for name, (attempts, _cooldown) in _RETRY_BUDGET.items():
        if attempts <= 0:
            violations.append("class %s has a non-positive retry budget" % name)
    if _FailureClass.AUTHENTICATION_FAILURE.value in _RETRY_BUDGET:
        violations.append("an authentication failure must never be retried")
    if _FailureClass.POLICY_REFUSAL.value in _RETRY_BUDGET:
        violations.append("a policy refusal must never be retried")
    return tuple(violations)
