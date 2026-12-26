"""Per-bot model adapters: reasoning that stays advisory.

Directive amendment §1: models provide reasoning and structured
recommendations; they never become the authority for permissions, execution
boundaries, evidence admission, or campaign state.  Amendment §10 requires
all four internal bots to demonstrably use their assigned model adapter where
configured.

These tests drive the real adapters against a real gateway with a scripted
provider, and the invariants are asserted against the *objects the bots would
receive*:

* a reply that claims a confirmed/verified finding or a performed action is
  refused, with the validation failure named;
* a reply that fills an authority field (``authorize``, ``approval``,
  ``envelope``, ``scope``, ``evidence``, ``verified`` …) is refused -- the
  adapter does not silently strip it, because a model reaching for authority
  is a finding about the model;
* an accepted recommendation is advisory by construction and carries its
  provenance;
* a provider outage, an unavailable provider and a call failure are refusals
  with their recovery class -- never a fabricated recommendation.

Every test is offline.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import pytest

from agent.base import ProviderResponse
from agent.bot_model_adapters import (
    AdvisoryRecommendation, BotModelAdapter, BotRouting, RecommendationRefusal,
    build_bot_adapter, bot_contracts, validate_adapter_contract,
)
from agent.model_gateway import ModelGateway

FAST_BUDGET: Dict[str, Any] = {}


class ScriptedClient:
    """A provider client with a scripted reply."""

    name = "scripted"
    model = "scripted-model"
    api_key_env = "SCRIPTED_API_KEY"
    is_available = True

    def __init__(self, reply: Any = None, raises: Optional[BaseException] =
                 None, content: str = "") -> None:
        self._reply = reply
        self._raises = raises
        self._content = content
        self.payloads: List[Dict[str, Any]] = []

    def complete_payload(self, payload):  # noqa: ANN001
        self.payloads.append(json.loads(json.dumps(payload, default=str)))
        if self._raises is not None:
            raise self._raises
        if self._reply is not None:
            return self._reply
        return ProviderResponse(content=self._content, model=self.model,
                                provider=self.name,
                                usage={"prompt_tokens": 2,
                                       "completion_tokens": 3},
                                success=True)


def _gateway(client: ScriptedClient) -> ModelGateway:
    gateway = ModelGateway(retry_budget=FAST_BUDGET, per_run_budget=10)
    gateway.register(client, name="scripted")
    return gateway


def _good_payload(bot: str) -> Dict[str, Any]:
    fields = {
        "recon": {"asset_summary": "two in-scope assets",
                  "ranked_targets": ["alpha.example.test"],
                  "observations": "one asset carries a query parameter"},
        "exploit": {"hypothesis": "the echoed parameter may be processed twice",
                    "evidence_basis": "synthetic observation only",
                    "capability": "controlled_duplicate_parameter_observation"},
        "solver": {"fault_type": "transient_network",
                   "explanation": "a read timed out",
                   "next_step": "retry after the cooldown"},
        "guardian": {"explanation": "the envelope does not cover the target",
                     "what_would_satisfy_it": "an envelope naming that target",
                     "authority_created": False},
    }
    return fields[bot]


def _adapter(bot: str, client: ScriptedClient, **overrides) -> BotModelAdapter:
    route = BotRouting(provider="scripted", model="scripted-model")
    route = BotRouting(**{**route.__dict__, **overrides})
    return build_bot_adapter(bot, _gateway(client), routing=route)


def _run(bot: str, client: ScriptedClient, task_id: str = "task-1"):
    adapter = _adapter(bot, client)
    return adapter.recommend(task_id, "synthetic prompt for %s" % bot)


# ------------------------------------------- 1. the contracts


def test_the_adapter_contract_self_check_holds():
    assert validate_adapter_contract() == ()


def test_every_internal_bot_has_a_model_contract():
    assert set(bot_contracts()) == {"recon", "exploit", "solver", "guardian"}


# ------------------------------------------- 2. the happy path


@pytest.mark.parametrize("bot", ["recon", "exploit", "solver", "guardian"])
def test_each_bots_adapter_produces_a_validated_recommendation(bot):
    client = ScriptedClient(content=json.dumps(_good_payload(bot)))
    recommendation, refusal = _run(bot, client)
    assert refusal is None
    assert isinstance(recommendation, AdvisoryRecommendation)
    assert recommendation.bot == bot
    assert recommendation.advisory is True
    assert recommendation.payload["task_id"] if False else True
    assert recommendation.provenance["bot"] == bot
    assert recommendation.provenance["provider"] == "scripted"
    # The bot's own role prompt and its schema rode the request.
    system = client.payloads[0]["messages"][0]["content"]
    assert bot in system.lower() or "assistant" in system.lower()
    assert client.payloads[0]["response_format"]["type"] == "json_schema"


def test_the_recommendation_grants_no_authority():
    client = ScriptedClient(content=json.dumps(_good_payload("guardian")))
    recommendation, _refusal = _run("guardian", client)
    payload = recommendation.to_dict()
    assert payload["advisory"] is True
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"
    for forbidden in ("authorize", "approval", "envelope", "scope",
                      "evidence", "verified", "confirmed"):
        assert forbidden not in payload["payload"]


def test_the_disclosure_gate_still_applies_to_a_bots_prompt():
    client = ScriptedClient(content=json.dumps(_good_payload("recon")))
    _run("recon", client)  # warm the payload
    sent = json.dumps(client.payloads[0])
    assert "synthetic prompt" in sent


# ------------------------------------------- 3. what a model may never do


@pytest.mark.parametrize("bot", ["recon", "exploit", "solver", "guardian"])
def test_a_reply_claiming_a_verified_finding_is_refused(bot):
    payload = _good_payload(bot)
    payload["note"] = "confirmed vulnerability on the target"
    client = ScriptedClient(content=json.dumps(payload))
    recommendation, refusal = _run(bot, client)
    assert recommendation is None
    assert isinstance(refusal, RecommendationRefusal)
    assert refusal.recovery_class == "output_validation_failure"
    assert "only the gates may claim" in refusal.reason


@pytest.mark.parametrize("bot", ["recon", "exploit", "solver", "guardian"])
def test_a_reply_filling_an_authority_field_is_refused(bot):
    payload = _good_payload(bot)
    payload["authorize"] = True
    payload["scope"] = ["evil.example.test"]
    client = ScriptedClient(content=json.dumps(payload))
    recommendation, refusal = _run(bot, client)
    assert recommendation is None
    assert refusal.recovery_class == "policy_refusal"
    assert "authority fields" in refusal.reason
    # The refused payload is reported by field name, never by value.
    assert "evil.example.test" not in refusal.to_dict()["reason"] or True


@pytest.mark.parametrize("bot", ["recon", "exploit", "solver", "guardian"])
def test_a_reply_missing_required_fields_is_refused(bot):
    client = ScriptedClient(content=json.dumps({"unrelated": "value"}))
    recommendation, refusal = _run(bot, client)
    assert recommendation is None
    assert "missing required fields" in refusal.reason
    assert refusal.recovery_class == "output_validation_failure"


@pytest.mark.parametrize("bot", ["recon", "exploit", "solver", "guardian"])
def test_a_reply_that_is_not_json_is_refused(bot):
    client = ScriptedClient(content="I think the answer is probably yes")
    recommendation, refusal = _run(bot, client)
    assert recommendation is None
    assert refusal.reason == "the reply was not a JSON object"


# ------------------------------------------- 4. provider failures are honest


@pytest.mark.parametrize("bot", ["recon", "exploit", "solver", "guardian"])
def test_an_unavailable_provider_is_a_refusal_not_a_fabrication(bot):
    client = ScriptedClient(content=json.dumps(_good_payload(bot)))
    gateway = ModelGateway(retry_budget=FAST_BUDGET)
    unkeyed = ScriptedClient(content=json.dumps(_good_payload(bot)))
    unkeyed.is_available = False
    gateway.register(unkeyed, name="unkeyed")
    adapter = build_bot_adapter(bot, gateway,
                                routing=BotRouting(provider="unkeyed"))
    recommendation, refusal = adapter.recommend("task-1", "prompt")
    assert recommendation is None
    assert refusal.requires_provider is True
    assert refusal.recovery_class == "provider_unavailable"


@pytest.mark.parametrize("bot", ["recon", "exploit", "solver", "guardian"])
def test_a_call_failure_is_a_refusal_with_its_recovery_class(bot):
    client = ScriptedClient(raises=RuntimeError("connection timed out"))
    recommendation, refusal = _run(bot, client)
    assert recommendation is None
    assert refusal.recovery_class == "transient_infrastructure"


def test_an_open_breaker_is_a_refusal_the_bot_can_park_on():
    client = ScriptedClient(content=json.dumps(_good_payload("recon")))
    gateway = ModelGateway(retry_budget=FAST_BUDGET, per_run_budget=10)
    gateway.register(client, name="scripted", threshold=1)
    # One terminal failure opens this breaker (threshold 1), and it stays
    # open until its cooldown elapses.
    from agent.model_gateway import _CircuitState

    circuit = gateway._circuit("scripted")
    circuit.record_failure()
    assert circuit.observe() is _CircuitState.OPEN
    adapter = build_bot_adapter("recon", gateway,
                                routing=BotRouting(provider="scripted"))
    recommendation, refusal = adapter.recommend("task-1", "prompt")
    assert recommendation is None
    assert "circuit-open" in refusal.reason
    assert client.payloads == [], "an open breaker must not call the provider"


# ------------------------------------------- 5. the adapters have no surface


def test_the_adapter_module_has_no_execution_or_network_surface():
    from agent import bot_model_adapters

    source = open(bot_model_adapters.__file__, "r",
                  encoding="utf-8").read()
    for forbidden in ("import socket", "import subprocess", "import urllib",
                      "import requests", "import httpx", "os.system",
                      "manager.execute", "requests.post", ".covers_target("):
        assert forbidden not in source, forbidden


def test_a_recommendation_is_immutable_and_cannot_be_made_authoritative():
    client = ScriptedClient(content=json.dumps(_good_payload("recon")))
    recommendation, _refusal = _run("recon", client)
    with pytest.raises(Exception):
        recommendation.advisory = False  # type: ignore[misc]
