"""The model gateway: hardened calls, honest failures.

Directive amendment §4 requires timeouts, cancellation propagation, bounded
retries, explicit handling of rate limits / transient errors / authentication
failures / malformed output / outages, fallback, concurrency limits, per-run
budgets, telemetry, circuit breakers, and an honest waiting state when every
provider is unavailable -- and it forbids fabricating model responses.

These tests drive the real gateway against deterministic fake providers, so
every property is observed where it happens: the retry decision, the breaker
transition, the cancellation check, the budget, the telemetry row, and the
redacted error text.  Retry cooldowns are injected at zero so the suite
stays fast and offline; the production defaults come from configuration.

Every test is offline.
"""

from __future__ import annotations

import json

import threading
import time
from typing import Any, List, Optional

import pytest

from agent.base import ProviderResponse
from agent.model_gateway import (
    GatewayUnavailable, ModelCallError, ModelGateway, build_default_gateway,
    gateway_status, validate_model_gateway_contract,
)

CANARY = "sk-canary-DO-NOT-USE-7f3a9c41"

#: Zero-second cooldowns for the tests; the production table is real.
FAST_BUDGET = {"transient_infrastructure": (3, 0.0),
               "rate_limited": (2, 0.0),
               "provider_unavailable": (2, 0.0)}


class FakeClient:
    """A deterministic provider client with a scripted behaviour."""

    def __init__(self, *, name: str = "fake", model: str = "fake-model",
                 available: bool = True, replies: Optional[List[Any]] = None,
                 raises: Optional[BaseException] = None,
                 content: str = '{"ok": true}') -> None:
        self.name = name
        self.model = model
        self.api_key_env = "FAKE_API_KEY"
        self.is_available = available
        self._replies = list(replies or [])
        self._raises = raises
        self._content = content
        self.calls: List[Any] = []
        self._lock = threading.Lock()

    def complete_payload(self, payload):  # noqa: ANN001
        with self._lock:
            self.calls.append(dict(payload))
        if self._raises is not None:
            raise self._raises
        if self._replies:
            return self._replies.pop(0)
        return ProviderResponse(content=self._content, model=self.model,
                                provider=self.name,
                                usage={"prompt_tokens": 3,
                                       "completion_tokens": 4},
                                success=True)


def _gateway(client: FakeClient, *, threshold: int = 3, **overrides) -> ModelGateway:
    settings = {"timeout_seconds": 120.0, "max_concurrent": 2,
                "per_run_budget": 20, "retry_budget": FAST_BUDGET}
    settings.update(overrides)
    gateway = ModelGateway(**settings)
    gateway.register(client, name=client.name, threshold=threshold)
    return gateway


def _reply(**overrides) -> ProviderResponse:
    base = dict(content='{"ok": true}', model="fake-model", provider="fake",
                success=True, usage={"prompt_tokens": 3,
                                     "completion_tokens": 4})
    base.update(overrides)
    return ProviderResponse(**base)


# ------------------------------------------- 1. the contract and the honest empty


def test_the_gateway_contract_self_check_holds():
    assert validate_model_gateway_contract() == ()


def test_a_missing_provider_name_is_refused_not_guessed():
    gateway = ModelGateway(retry_budget=FAST_BUDGET)
    with pytest.raises(GatewayUnavailable):
        gateway.complete(provider="", prompt="probe")


def test_an_unregistered_provider_is_refused():
    gateway = ModelGateway(retry_budget=FAST_BUDGET)
    with pytest.raises(GatewayUnavailable):
        gateway.complete(provider="nobody", prompt="probe")


def test_a_provider_without_its_key_is_refused_with_the_reason():
    client = FakeClient(available=False)
    gateway = _gateway(client)
    with pytest.raises(GatewayUnavailable) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert "no API key configured" in str(excinfo.value)
    assert client.calls == [], "an unkeyed provider must never be called"


def test_no_failure_ever_fabricates_a_reply():
    """A failed call raises; it never returns invented content."""
    client = FakeClient(raises=RuntimeError("connection timed out"))
    gateway = _gateway(client)
    with pytest.raises(ModelCallError):
        gateway.complete(provider="fake", prompt="probe")
    assert gateway.telemetry() and all(row.ok is False
                                       for row in gateway.telemetry())


# ------------------------------------------- 2. the success path


def test_a_successful_call_returns_the_providers_reply():
    client = FakeClient()
    gateway = _gateway(client)
    reply = gateway.complete(provider="fake", prompt="probe", system="rules",
                             temperature=0.1, max_tokens=64)
    assert reply.content == '{"ok": true}'
    assert reply.provider == "fake"
    assert reply.model == "fake-model"
    assert reply.usage == {"prompt_tokens": 3, "completion_tokens": 4}
    assert reply.retries == 0
    # The payload carries the structured request, not a flattened prompt.
    payload = client.calls[0]
    assert payload["messages"][0] == {"role": "system", "content": "rules"}
    assert payload["messages"][-1] == {"role": "user", "content": "probe"}
    assert payload["temperature"] == 0.1
    assert payload["max_tokens"] == 64
    assert payload["model"] == "fake-model"


def test_a_tool_request_and_schema_ride_the_payload():
    client = FakeClient()
    gateway = _gateway(client)
    gateway.complete(provider="fake", prompt="probe",
                     tools=[{"type": "function", "function": {"name": "f"}}],
                     response_schema={"type": "object"})
    payload = client.calls[0]
    assert payload["tools"] == [{"type": "function",
                                 "function": {"name": "f"}}]
    assert payload["response_format"]["type"] == "json_schema"


def test_the_legacy_complete_interface_still_works():
    """A provider without complete_payload is adapted, not rejected."""
    class LegacyClient:
        name = "legacy"
        model = "legacy-model"
        api_key_env = "LEGACY_KEY"
        is_available = True

        def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
            return ProviderResponse(content='{"legacy": true}',
                                    model=self.model, provider=self.name,
                                    success=True)

    gateway = ModelGateway(retry_budget=FAST_BUDGET)
    gateway.register(LegacyClient(), name="legacy")
    reply = gateway.complete(provider="legacy", prompt="probe", system="rules")
    assert reply.content == '{"legacy": true}'


# ------------------------------------------- 3. bounded retries and classification


def test_a_transient_failure_is_retried_and_then_succeeds():
    client = FakeClient(replies=[_reply(success=False,
                                        error="connection timed out"),
                                 _reply()])
    gateway = _gateway(client)
    reply = gateway.complete(provider="fake", prompt="probe")
    assert reply.content == '{"ok": true}'
    assert reply.retries == 1
    assert len(client.calls) == 2


def test_the_retry_budget_is_exhausted_rather_than_infinite():
    client = FakeClient(replies=[_reply(success=False,
                                        error="connection timed out")
                                 for _ in range(10)])
    gateway = _gateway(client)
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert excinfo.value.recovery_class == "transient_infrastructure"
    # 1 attempt + 3 retries, then the budget is spent.
    assert len(client.calls) == 4


def test_an_authentication_failure_is_never_retried():
    client = FakeClient(replies=[_reply(success=False,
                                        error="HTTP 401: unauthorized")
                                 for _ in range(5)])
    gateway = _gateway(client)
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert excinfo.value.recovery_class == "authentication_failure"
    assert len(client.calls) == 1


def test_a_rate_limit_is_retried_on_its_own_budget():
    client = FakeClient(replies=[_reply(success=False, error="HTTP 429: rate "
                                                            "limited")
                                 for _ in range(5)])
    gateway = _gateway(client)
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert excinfo.value.recovery_class == "rate_limited"
    assert len(client.calls) == 3  # 1 + 2 retries


def test_a_provider_outage_is_retried_then_reported():
    client = FakeClient(replies=[_reply(success=False,
                                        error="503 service unavailable")
                                 for _ in range(5)])
    gateway = _gateway(client)
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert excinfo.value.recovery_class == "provider_unavailable"
    assert len(client.calls) == 3


def test_an_empty_reply_is_a_validation_failure_and_is_not_retried():
    client = FakeClient(replies=[_reply(content="   ") for _ in range(4)])
    gateway = _gateway(client)
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert excinfo.value.recovery_class == "output_validation_failure"
    assert len(client.calls) == 1


def test_an_unclassifiable_exception_is_never_guessed_retryable():
    client = FakeClient(raises=RuntimeError("something nobody classified"))
    gateway = _gateway(client)
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert excinfo.value.recovery_class == "unknown"
    assert len(client.calls) == 1


def test_a_secret_in_a_failure_message_is_redacted_in_the_error():
    client = FakeClient(raises=RuntimeError(
        "provider rejected key=%s (unauthorized)" % CANARY))
    gateway = _gateway(client)
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert CANARY not in str(excinfo.value)
    assert CANARY not in excinfo.value.detail
    assert "unauthorized" in str(excinfo.value)


# ------------------------------------------- 4. the circuit breaker


def test_the_breaker_opens_after_the_threshold_and_refuses_fast():
    client = FakeClient(replies=[_reply(success=False,
                                        error="503 service unavailable")
                                 for _ in range(10)])
    # Two consecutive failed calls open this breaker: the breaker counts
    # terminal call failures, and one call already spends its retry budget.
    gateway = _gateway(client, threshold=2)
    for _ in range(2):
        with pytest.raises(ModelCallError):
            gateway.complete(provider="fake", prompt="probe")
    assert gateway.breaker_states()["fake"]["state"] == "open"
    # An open breaker refuses without calling the provider.
    calls_before = len(client.calls)
    with pytest.raises(GatewayUnavailable) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert "circuit-open" in str(excinfo.value)
    assert len(client.calls) == calls_before


def test_the_breaker_half_opens_after_the_cooldown_and_closes_on_success():
    # Two failed calls spend the retry budget exactly (3 attempts each),
    # so the seventh reply is the one the half-open probe must receive.
    client = FakeClient(replies=[_reply(success=False,
                                        error="503 service unavailable")
                                 for _ in range(6)] + [_reply()])
    gateway = _gateway(client, threshold=2)
    for _ in range(2):
        with pytest.raises(ModelCallError):
            gateway.complete(provider="fake", prompt="probe")
    assert gateway.breaker_states()["fake"]["state"] == "open"
    # Age the failure past the cooldown (0.01s, not the production 60s).
    state = gateway._circuit("fake")
    state.cooldown_seconds = 0.01
    state.last_failure_epoch = time.time() - 1.0
    assert state.observe().value == "half_open"
    reply = gateway.complete(provider="fake", prompt="probe")
    assert reply.content == '{"ok": true}'
    assert gateway.breaker_states()["fake"]["state"] == "closed"


# ------------------------------------------- 5. cancellation, budget, concurrency


def test_a_stop_in_force_prevents_the_call_entirely():
    client = FakeClient()
    gateway = _gateway(client, stop_provider=lambda: True)
    with pytest.raises(GatewayUnavailable) as excinfo:
        gateway.complete(provider="fake", prompt="probe")
    assert "stop is in force" in str(excinfo.value)
    assert client.calls == []


def test_a_stop_arriving_during_retries_ends_the_retry_loop():
    client = FakeClient(replies=[_reply(success=False,
                                        error="connection timed out")
                                 for _ in range(10)])
    gateway = _gateway(client, stop_provider=lambda: False)
    # The stop arrives while the second attempt is in flight: the loop must
    # end with an honest refusal, never by retrying through the stop.
    original = gateway._stop_requested
    calls = {"n": 0}

    def stop_after_first(*_args):
        calls["n"] += 1
        return calls["n"] > 1

    gateway._stop_requested = stop_after_first
    with pytest.raises(GatewayUnavailable):
        gateway.complete(provider="fake", prompt="probe")
    assert calls["n"] > 1
    gateway._stop_requested = original


def test_the_per_run_budget_is_a_budget():
    client = FakeClient()
    gateway = _gateway(client, per_run_budget=2)
    gateway.complete(provider="fake", prompt="one")
    gateway.complete(provider="fake", prompt="two")
    with pytest.raises(GatewayUnavailable) as excinfo:
        gateway.complete(provider="fake", prompt="three")
    assert "budget" in str(excinfo.value)
    assert len(client.calls) == 2


def test_the_concurrency_bound_is_enforced():
    inside = {"now": 0, "max": 0}
    lock = threading.Lock()
    release = threading.Event()

    class SlowClient(FakeClient):
        def complete_payload(self, payload):  # noqa: ANN001
            with lock:
                inside["now"] += 1
                inside["max"] = max(inside["max"], inside["now"])
            release.wait(2.0)
            with lock:
                inside["now"] -= 1
            return _reply()

    gateway = _gateway(SlowClient(), max_concurrent=2)
    threads = [threading.Thread(target=lambda: gateway.complete(
        provider="fake", prompt="p")) for _ in range(6)]
    for thread in threads:
        thread.start()
    time.sleep(0.2)
    release.set()
    for thread in threads:
        thread.join(5.0)
    assert inside["max"] <= 2, "more calls ran at once than the bound permits"
    assert len(gateway.telemetry()) == 6


# ------------------------------------------- 6. telemetry and health


def test_the_telemetry_records_every_attempt_with_its_class():
    client = FakeClient(replies=[_reply(success=False,
                                        error="connection timed out"),
                                 _reply()])
    gateway = _gateway(client)
    gateway.complete(provider="fake", prompt="probe")
    rows = gateway.telemetry()
    assert len(rows) == 2
    assert rows[0].ok is False
    assert rows[0].failure_class == "transient_infrastructure"
    assert rows[1].ok is True
    assert rows[1].prompt_tokens == 3
    assert rows[1].completion_tokens == 4


def test_health_reports_an_unkeyed_provider_without_raising():
    gateway = ModelGateway(retry_budget=FAST_BUDGET)
    gateway.register(FakeClient(available=False), name="unkeyed")
    health = gateway.health()
    row = health["providers"][0]
    assert row["provider"] == "unkeyed"
    assert row["available"] is False
    assert row["key_env"] == "FAKE_API_KEY"
    # Only the env-var name appears, never a value.
    assert "=" not in json_dumps(health)


def json_dumps(payload) -> str:
    import json
    return json.dumps(payload)


def test_the_gateway_status_grants_nothing():
    gateway = _gateway(FakeClient())
    status = gateway_status(gateway)
    assert status["authorization_implied"] is False
    assert status["boundary"] == "STOP"


# ------------------------------------------- 7. configuration


def test_the_default_gateway_registers_the_configured_providers():
    gateway = build_default_gateway()
    names = set(gateway.providers())
    assert "nvidia-build" in names
    assert gateway.model_for("nvidia-build")
    # The status surface reads the same configuration.
    health = gateway.health()
    rows = {row["provider"]: row for row in health["providers"]}
    assert rows["nvidia-build"]["key_env"] == "NVIDIA_BUILD_API_KEY"
    assert isinstance(rows["nvidia-build"]["available"], bool)


def test_a_disabled_configuration_row_is_not_registered():
    from bugbounty.cli.commands.model import cmd_model_status  # noqa: F401
    from agent import model_gateway as module

    class _Row:
        name = "nvidia-build"
        model = "m"
        api_key_env = "NVIDIA_BUILD_API_KEY"
        base_url = ""
        enabled = False
        priority = 1
        timeout_seconds = 30

    class _Settings:
        providers = [_Row()]

        def __init__(self, *args, **kwargs):
            pass

    import bugbounty.cli.utils as utils

    original = utils.load_settings
    utils.load_settings = lambda *a, **k: _Settings()
    try:
        gateway = module.build_default_gateway()
    finally:
        utils.load_settings = original
    assert "nvidia-build" not in gateway.providers()


# ------------------------------------------- the aggregate (shared) budget


class _CountingProvider:
    """A provider that counts every attempt it is actually handed."""

    def __init__(self, *, name: str = "counting",
                 behavior: str = "succeed") -> None:
        self.name = name
        self.model = "counting-model"
        self.api_key_env = "COUNTING_API_KEY"
        self.is_available = True
        self._behavior = behavior
        self.attempts: List[Any] = []

    def complete_payload(self, payload):  # noqa: ANN001
        self.attempts.append(json.loads(json.dumps(payload, default=str)))
        if self._behavior == "transient":
            return ProviderResponse(content="", model=self.model,
                                    provider=self.name, success=False,
                                    error="connection timed out")
        if self._behavior == "refuse_structured":
            return ProviderResponse(content="", model=self.model,
                                    provider=self.name, success=False,
                                    error="400: response_format is not "
                                          "supported")
        return ProviderResponse(content='{"ok": true}', model=self.model,
                                provider=self.name,
                                usage={"prompt_tokens": 1,
                                       "completion_tokens": 1},
                                success=True)


def _gateway_with(provider: _CountingProvider, *, shared_budget,
                  retry_budget=None):
    from agent.model_gateway import ModelGateway

    gateway = ModelGateway(retry_budget=dict(retry_budget or {}),
                           per_run_budget=100,
                           shared_budget=shared_budget)
    gateway.register(provider, name=provider.name)
    return gateway


def test_a_shared_budget_is_reserved_atomically():
    """Two gateways cannot each reserve the last slot."""
    from agent.model_gateway import SharedRequestBudget

    budget = SharedRequestBudget(2)
    assert budget.try_reserve() is True
    assert budget.try_reserve() is True
    assert budget.try_reserve() is False
    assert budget.snapshot() == {"limit": 2, "used": 2, "remaining": 0}


def test_separate_gateways_share_one_aggregate_budget():
    """THE TEST THE OPERATOR ASKED FOR.

    Three gateways -- one per role, which is exactly what a benchmark that
    builds a gateway per role looks like -- share one budget.  The aggregate
    number of attempts handed to providers is the budget, not three
    budgets.
    """
    from agent.model_gateway import SharedRequestBudget

    budget = SharedRequestBudget(3)
    providers = [_CountingProvider(name="recon"),
                 _CountingProvider(name="exploit"),
                 _CountingProvider(name="solver")]
    gateways = [_gateway_with(p, shared_budget=budget) for p in providers]
    for index, gateway in enumerate(gateways):
        gateway.complete(provider=providers[index].name, prompt="synthetic")
    # Three attempts in total: the fourth is refused by the shared budget.
    with pytest.raises(GatewayUnavailable) as excinfo:
        gateways[0].complete(provider="recon", prompt="synthetic")
    assert "shared request budget" in str(excinfo.value)
    attempts = [len(p.attempts) for p in providers]
    assert sum(attempts) == 3, attempts
    # Denied attempts never reach a provider.
    assert attempts == [1, 1, 1]
    # And the exhaustion is recorded truthfully, not swallowed.
    rows = [row.to_dict() for row in gateways[0].telemetry()]
    refused = [row for row in rows if not row["ok"]]
    assert refused and refused[-1]["failure_class"] == "policy_refusal"


def test_the_shared_budget_bounds_retries_and_fallbacks():
    """A retry and a downgrade are still attempts: the aggregate holds."""
    from agent.model_gateway import SharedRequestBudget

    budget = SharedRequestBudget(3)
    # A gateway whose provider always fails transiently: every retry is an
    # attempt, and the shared budget stops the sequence.  The last call ends
    # in GatewayUnavailable -- the budget's refusal -- rather than a provider
    # failure, which is the truthful distinction.
    retry_provider = _CountingProvider(name="retrying",
                                       behavior="transient")
    retry_gateway = _gateway_with(
        retry_provider, shared_budget=budget,
        retry_budget={"transient_infrastructure": (10, 0.0)})
    # The first call spends all three reserved slots inside its own retry
    # loop and is then refused by the shared budget; the attempt count is the
    # budget, not the retry budget.
    with pytest.raises(GatewayUnavailable):
        retry_gateway.complete(provider="retrying", prompt="synthetic")
    assert len(retry_provider.attempts) == 3
    assert budget.snapshot()["remaining"] == 0
    # And a second call is refused with no further attempt reaching the
    # provider -- the budget was spent by the first call's retries, which is
    # exactly what an aggregate cap must prevent.
    with pytest.raises(GatewayUnavailable):
        retry_gateway.complete(provider="retrying", prompt="synthetic")
    assert len(retry_provider.attempts) == 3
    # The budget is spent: another gateway, another role, is refused without
    # a single attempt reaching its provider.
    other = _CountingProvider(name="other")
    other_gateway = _gateway_with(other, shared_budget=budget)
    with pytest.raises(GatewayUnavailable):
        other_gateway.complete(provider="other", prompt="synthetic")
    assert other.attempts == []


def test_the_shared_budget_bounds_the_structured_output_downgrade():
    """A provider that refuses structured output triggers one downgrade; the
    shared budget still counts both attempts."""
    from agent.model_gateway import SharedRequestBudget

    budget = SharedRequestBudget(1)
    provider = _CountingProvider(name="downgrading",
                                 behavior="refuse_structured")
    gateway = _gateway_with(provider, shared_budget=budget)
    with pytest.raises((ModelCallError, GatewayUnavailable)):
        gateway.complete(provider="downgrading", prompt="synthetic",
                         response_schema={"type": "object"})
    # One attempt only: the second (the downgrade) is refused by the shared
    # budget before it can reach the provider.
    assert len(provider.attempts) == 1
    assert budget.snapshot()["remaining"] == 0


def test_the_shared_budget_is_narrower_than_the_gateway_budget():
    """The stricter of the two limits wins."""
    from agent.model_gateway import SharedRequestBudget

    budget = SharedRequestBudget(2)
    provider = _CountingProvider(name="narrow")
    gateway = _gateway_with(provider, shared_budget=budget,
                            retry_budget={"transient_infrastructure": (10,
                                                                      0.0)})
    provider._behavior = "transient"
    with pytest.raises((ModelCallError, GatewayUnavailable)):
        gateway.complete(provider="narrow", prompt="synthetic")
    assert len(provider.attempts) == 2  # the two reserved slots, both spent
    with pytest.raises(GatewayUnavailable):
        gateway.complete(provider="narrow", prompt="synthetic")
    assert len(provider.attempts) == 2


def test_a_gateway_without_a_shared_budget_is_unchanged():
    """Default behaviour is untouched: no shared budget, no change."""
    provider = _CountingProvider(name="solo")
    gateway = _gateway_with(provider, shared_budget=None)
    reply = gateway.complete(provider="solo", prompt="synthetic")
    assert reply.content == '{"ok": true}'
    health = gateway.health()
    assert health["shared_budget"] is None
    assert health["per_run_budget"] == 100


def test_the_cli_cap_becomes_a_shared_budget():
    """The CLI's --max-requests now yields ONE shared budget, not a number."""
    from agent.model_gateway import SharedRequestBudget
    from bugbounty.cli.commands.model import _request_budget

    class _Args:
        max_requests = 3

    budget = _request_budget(_Args())
    assert isinstance(budget, SharedRequestBudget)
    assert budget.limit == 3
    assert budget.snapshot()["remaining"] == 3

    class _NoCap:
        max_requests = 0

    assert _request_budget(_NoCap()) is None
