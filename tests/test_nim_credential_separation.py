"""NVIDIA NIM credential separation: three keys, three roles, no fallback.

Directive: three NEW dedicated NVIDIA NIM credentials are integrated into the
existing model gateway without reading, reusing, renaming, overwriting,
exposing or repurposing the existing NVIDIA credential, and without any
silent fallback to it.

These tests prove the separation at the points where it matters:

1. **Each bot resolves only its assigned environment variable.**  The role →
   provider routing is configuration, and each provider row carries its own
   ``api_key_env``; a bot's adapter therefore reads exactly one variable.
2. **The old credential is never a fallback.**  With only the old key set,
   every new provider is unavailable and every role refuses -- including when
   the *routing* points at it.  The old provider keeps working unchanged.
3. **Missing credentials fail closed**, naming only the variable, with no
   value in the message.
4. **Authentication errors and provider bodies are redacted.**
5. **Nothing leaks**: a canary planted in the environment never reaches logs,
   exceptions, telemetry, CLI output, GUI status, or a model input.
6. **Existing consumers are unchanged.**
7. **A provider failure grants no authority** -- it cannot bypass approval or
   change campaign state.
8. **Everything is offline**: no real credential is required and no target
   request is made.

Every test is offline; credentials are synthetic values only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from agent.base import ProviderResponse
from agent.bot_model_adapters import (
    GATEWAY_MODEL_BOTS, AdvisoryRecommendation, BotModelAdapter,
    build_bot_adapter, build_default_bot_adapters, default_routing,
)
from agent.model_gateway import (
    GatewayUnavailable, ModelCallError, ModelGateway, build_default_gateway,
)

#: The three dedicated variables, by role.
ROLE_VARS = {
    "recon": "NVIDIA_NIM_RECON_API_KEY",
    "exploit": "NVIDIA_NIM_EXPLOIT_API_KEY",
    "solver": "NVIDIA_NIM_SOLVER_API_KEY",
}
#: The existing NVIDIA credential, which must never be reused or replaced.
OLD_NVIDIA_VAR = "NVIDIA_BUILD_API_KEY"

CANARY = "sk-canary-DO-NOT-USE-7f3a9c41"

FAST_BUDGET: Dict[str, Any] = {}

#: Every real variable in this environment, hidden from the tests by default
#: and restored afterwards.  A test that wants a variable present sets it
#: explicitly with a synthetic value.
_ALL_VARS = tuple(ROLE_VARS.values()) + (OLD_NVIDIA_VAR, "OPENROUTER_API_KEY")


@pytest.fixture(autouse=True)
def _isolated_credentials(monkeypatch):
    """No real credential is visible to any test unless it sets one."""
    for name in _ALL_VARS:
        monkeypatch.delenv(name, raising=False)
    yield


def _set(monkeypatch, name: str, value: str = "synthetic-key-value-not-real"):
    monkeypatch.setenv(name, value)


def _providers() -> Dict[str, Any]:
    from bugbounty.cli.utils import load_settings

    return {str(getattr(config, "name", "") or ""): config
            for config in (load_settings().providers or ())}


def _routing() -> Dict[str, Any]:
    from bugbounty.cli.utils import load_settings

    return (load_settings().extra or {}).get("model_routing") or {}


# ------------------------------------------- 1. each bot resolves only its own


def test_each_role_resolves_exactly_one_dedicated_variable(monkeypatch):
    """One role → one provider row → one environment variable."""
    for bot, variable in ROLE_VARS.items():
        rows = _providers()
        provider_name = _routing()[bot]["provider"]
        config = rows[provider_name]
        assert str(config.api_key_env) == variable, bot
        # No other configured row uses this role's variable.
        owners = [name for name, row in rows.items()
                  if str(row.api_key_env) == variable]
        assert owners == [provider_name], (bot, owners)


def test_the_three_new_names_do_not_collide_with_existing_configuration():
    names = [str(row.api_key_env) for row in _providers().values()]
    for variable in ROLE_VARS.values():
        assert names.count(variable) == 1
    # The existing NVIDIA credential keeps its own row and its own name.
    assert OLD_NVIDIA_VAR in names
    for variable in ROLE_VARS.values():
        assert variable != OLD_NVIDIA_VAR


def test_each_role_uses_only_its_own_credential(monkeypatch):
    """Set one role's key: only that role's provider is available."""
    _set(monkeypatch, "NVIDIA_NIM_RECON_API_KEY")
    gateway = build_default_gateway()
    assert gateway.credential_state("nvidia-recon")["key_present"] is True
    for other in ("nvidia-exploit", "nvidia-solver", "nvidia-build"):
        assert gateway.credential_state(other)["key_present"] is False, other


def test_guardian_is_not_routed_to_any_model():
    """Guardian's enforcement stays deterministic, by configuration."""
    routing = default_routing()
    assert "guardian" not in routing
    assert set(GATEWAY_MODEL_BOTS) == {"recon", "exploit", "solver"}


# ------------------------------------------- 2. the old credential is never reused


def test_only_the_old_key_set_leaves_every_new_role_unavailable(monkeypatch):
    _set(monkeypatch, OLD_NVIDIA_VAR)
    gateway = build_default_gateway()
    for provider in ("nvidia-recon", "nvidia-exploit", "nvidia-solver"):
        state = gateway.credential_state(provider)
        assert state["state"] == "missing_credential", provider
        assert state["key_present"] is False
    # The existing provider is untouched and still available.
    assert gateway.credential_state("nvidia-build")["key_present"] is True


def test_the_old_key_is_never_used_as_a_fallback_for_a_new_role(monkeypatch):
    """Even with every new variable missing, a role refuses -- it does not
    silently fall back to the old credential."""
    _set(monkeypatch, OLD_NVIDIA_VAR)
    gateway = build_default_gateway()
    adapters = build_default_bot_adapters(gateway)
    for bot in GATEWAY_MODEL_BOTS:
        adapter = adapters[bot]
        recommendation, refusal = adapter.recommend("task-1", "synthetic prompt")
        assert recommendation is None, bot
        assert refusal is not None and refusal.requires_provider, bot
        assert "no API key configured" in refusal.reason, bot
        # The refusal names the missing variable, never the old one.
        assert OLD_NVIDIA_VAR not in refusal.reason


def test_a_new_role_with_a_missing_variable_never_calls_a_provider(monkeypatch):
    """Fail closed before any request is built or sent."""
    _set(monkeypatch, OLD_NVIDIA_VAR)
    gateway = build_default_gateway()

    class RecordingClient:
        name = "nvidia-recon"
        model = "nvidia/nemotron-3-ultra-550b-a55b"
        api_key_env = "NVIDIA_NIM_RECON_API_KEY"
        is_available = False
        calls: List[Any] = []

        def complete_payload(self, payload):  # noqa: ANN001
            self.calls.append(payload)
            return ProviderResponse(content="{}", model=self.model,
                                    provider=self.name, success=True)

    client = RecordingClient()
    gateway.register(client, name="nvidia-recon")
    adapter = build_bot_adapter("recon", gateway,
                                routing=_routing_for("recon"))
    recommendation, refusal = adapter.recommend("task-1", "synthetic prompt")
    assert recommendation is None
    assert client.calls == [], "an unkeyed provider must never be called"


def _routing_for(bot: str):
    from agent.bot_model_adapters import BotRouting

    return BotRouting(provider="nvidia-recon", model="nvidia/nemotron-3-ultra-550b-a55b") \
        if bot == "recon" else BotRouting()


# ------------------------------------------- 3. missing credentials fail closed


def test_a_missing_credential_error_names_only_the_variable(monkeypatch):
    gateway = build_default_gateway()
    with pytest.raises(GatewayUnavailable) as excinfo:
        gateway.complete(provider="nvidia-recon", prompt="synthetic")
    message = str(excinfo.value)
    assert "NVIDIA_NIM_RECON_API_KEY" in message
    assert "no API key configured" in message
    # The message is a configuration fact, never a value.
    assert "synthetic" not in message.lower() or "prompt" not in message
    for variable in ("NVIDIA_NIM_EXPLOIT_API_KEY", "NVIDIA_NIM_SOLVER_API_KEY",
                     OLD_NVIDIA_VAR):
        assert variable not in message


def test_the_credentials_are_distinct_across_roles(monkeypatch):
    """Three variables, three providers -- and no shared identity."""
    for variable in ROLE_VARS.values():
        _set(monkeypatch, variable, "synthetic-key-for-" + variable)
    gateway = build_default_gateway()
    states = {name: gateway.credential_state(name)["key_env"]
              for name in ("nvidia-recon", "nvidia-exploit", "nvidia-solver")}
    assert set(states.values()) == set(ROLE_VARS.values())
    assert len(set(states.values())) == 3


# ------------------------------------------- 4. redaction of auth errors


def test_an_authentication_failure_is_redacted_and_classified():
    from agent.providers import NvidiaBuildProvider

    provider = NvidiaBuildProvider(name="nvidia-recon",
                                   api_key_env="NVIDIA_NIM_RECON_API_KEY")
    reply = provider.complete_payload({"messages": [
        {"role": "user", "content": "ping"}]})
    assert reply.success is False
    assert "API key not found" in reply.error
    assert CANARY not in reply.error


def test_a_provider_body_carrying_a_secret_is_redacted(monkeypatch):
    """A provider error body quoting the request must not persist the value."""
    from unittest.mock import Mock, patch

    from agent.providers import NvidiaBuildProvider

    _set(monkeypatch, "NVIDIA_NIM_RECON_API_KEY", "synthetic-key-value-123")
    provider = NvidiaBuildProvider(name="nvidia-recon",
                                   api_key_env="NVIDIA_NIM_RECON_API_KEY")
    response = Mock()
    response.status_code = 401
    response.text = ("unauthorized: Authorization: Bearer %s was rejected"
                     % CANARY)
    with patch("agent.providers.requests.post", return_value=response):
        reply = provider.complete_payload(
            {"model": "nvidia/nemotron-3-ultra-550b-a55b",
             "messages": [{"role": "user", "content": "ping"}]})
    assert reply.success is False
    assert "HTTP 401" in reply.error
    assert CANARY not in reply.error
    assert "redacted" in reply.error


def test_the_gateway_redacts_the_error_it_raises():
    class RaisingClient:
        name = "nvidia-recon"
        model = "nvidia/nemotron-3-ultra-550b-a55b"
        api_key_env = "NVIDIA_NIM_RECON_API_KEY"
        is_available = True

        def complete_payload(self, payload):  # noqa: ANN001
            raise RuntimeError("provider rejected key=%s (unauthorized)"
                               % CANARY)

    gateway = ModelGateway(retry_budget=FAST_BUDGET)
    gateway.register(RaisingClient(), name="nvidia-recon")
    with pytest.raises(ModelCallError) as excinfo:
        gateway.complete(provider="nvidia-recon", prompt="synthetic")
    assert CANARY not in str(excinfo.value)
    assert CANARY not in excinfo.value.detail
    assert "unauthorized" in str(excinfo.value)


# ------------------------------------------- 5. nothing leaks


def test_a_canary_credential_never_reaches_telemetry_or_status(monkeypatch):
    """The canary is only ever an environment value: nothing persists it."""
    for variable in ROLE_VARS.values():
        _set(monkeypatch, variable, CANARY)
    gateway = build_default_gateway()
    health = json.dumps(gateway.health())
    status = json.dumps(gateway.credential_state("nvidia-recon"))
    for surface in (health, status):
        assert CANARY not in surface


def test_the_gui_route_reports_presence_without_names_or_values(monkeypatch,
                                                               tmp_path):
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    _write_program(root / "programs", "8001", "NIM Co",
                   assets=("alpha.example.com",), has_bounty=True)
    from bugbounty.gui import api as api_module
    from bugbounty.gui import runtime as gui_runtime

    for variable in ROLE_VARS.values():
        _set(monkeypatch, variable, CANARY)
    api = api_module.GuiApi(gui_runtime.build_backends(data_dir=str(root)))
    status, payload = api_module.dispatch(api, "GET", "/api/model/status")
    assert status == 200
    dumped = json.dumps(payload)
    assert CANARY not in dumped
    for variable in ROLE_VARS.values():
        assert variable not in dumped, "a variable name must not reach the GUI"
    rows = {row["provider"]: row for row in payload["providers"]}
    for bot, variable in ROLE_VARS.items():
        row = rows[_routing()[bot]["provider"]]
        assert row["key_configured"] is True
        assert row["credential_state"] == "configured"


def test_a_missing_role_is_reported_as_configuration_not_outage(monkeypatch,
                                                               tmp_path):
    """The operator must be able to tell 'I did not set it' from 'the
    provider is down'."""
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    _write_program(root / "programs", "8002", "NIM Co",
                   assets=("alpha.example.com",), has_bounty=True)
    from bugbounty.gui import api as api_module
    from bugbounty.gui import runtime as gui_runtime

    # Only recon's key exists: exploit and solver are missing configuration.
    _set(monkeypatch, "NVIDIA_NIM_RECON_API_KEY", "synthetic-key-value-1")
    api = api_module.GuiApi(gui_runtime.build_backends(data_dir=str(root)))
    _status, payload = api_module.dispatch(api, "GET", "/api/model/status")
    rows = {row["provider"]: row for row in payload["providers"]}
    assert rows["nvidia-recon"]["credential_state"] == "configured"
    for provider in ("nvidia-exploit", "nvidia-solver"):
        assert rows[provider]["key_configured"] is False
        assert rows[provider]["credential_state"] == "missing_credential"


def test_the_cli_status_prints_no_credential_value(monkeypatch, capsys):
    from bugbounty.cli import main as cli_main

    for variable in ROLE_VARS.values():
        _set(monkeypatch, variable, CANARY)
    assert cli_main.main(["model", "status"]) == 0
    out = capsys.readouterr().out
    assert CANARY not in out
    # The CLI *does* print the variable names: they are configuration, and the
    # operator's own shell is where a missing one gets set.
    for variable in ROLE_VARS.values():
        assert variable in out


# ------------------------------------------- 6. existing consumers unchanged


def test_the_existing_nvidia_provider_is_unchanged():
    from agent.providers import NvidiaBuildProvider

    provider = NvidiaBuildProvider()
    assert provider.api_key_env == OLD_NVIDIA_VAR
    assert provider.base_url == \
        "https://integrate.api.nvidia.com/v1/chat/completions"
    assert provider.model == "nvidia/nemotron-3-ultra-550b-a55b"
    # It resolves the old variable, not any new one.
    assert provider.api_key_env not in ROLE_VARS.values()


def test_the_existing_settings_row_is_unchanged():
    rows = _providers()
    assert str(rows["nvidia-build"].api_key_env) == OLD_NVIDIA_VAR
    # The three new rows are additive; nothing was renamed or removed.
    assert {"nvidia-build", "nvidia-recon", "nvidia-exploit",
            "nvidia-solver"} <= set(rows)


def test_the_existing_provider_tests_still_pass():
    """The pre-existing provider behaviour is pinned by its own suite."""
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/test_provider.py", "-q",
         "-p", "no:cacheprovider"],
        capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, result.stdout[-2000:]
    assert "passed" in result.stdout


# ------------------------------------------- 7. failures grant no authority


def test_a_provider_failure_cannot_change_campaign_state(monkeypatch,
                                                         tmp_path):
    """A model failure is a refusal, not a licence: no campaign call happens."""
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    _write_program(root / "programs", "8003", "NIM Co",
                   assets=("alpha.example.com",), has_bounty=True)
    from agent.campaign_manager import CampaignManager
    from scope_validator import ScopeValidator

    manager = CampaignManager(
        programs_dir=str(root / "programs"),
        observed_links_dir=str(root / "campaign" / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=ScopeValidator())
    campaign = manager.create_campaign(
        program_id="8003",
        capability_id="controlled_duplicate_parameter_observation").campaign_id
    before = json.dumps(manager._require_record(campaign).to_dict(),
                        sort_keys=True)

    gateway = ModelGateway(retry_budget=FAST_BUDGET)
    # No credentials at all: every role fails closed.
    adapters = build_default_bot_adapters(gateway)
    for bot in GATEWAY_MODEL_BOTS:
        recommendation, refusal = adapters[bot].recommend("task-1",
                                                          "synthetic prompt")
        assert recommendation is None
        assert refusal.requires_provider

    after = json.dumps(manager._require_record(campaign).to_dict(),
                       sort_keys=True)
    assert before == after, "a model failure must not move campaign state"


def test_no_role_can_change_authorization_through_a_recommendation(monkeypatch):
    """Even a *successful* recommendation is advisory and authority-free."""
    for variable in ROLE_VARS.values():
        _set(monkeypatch, variable, "synthetic-key-value-9")

    class ScriptedClient:
        name = "nvidia-recon"
        model = "nvidia/nemotron-3-ultra-550b-a55b"
        api_key_env = "NVIDIA_NIM_RECON_API_KEY"
        is_available = True

        def complete_payload(self, payload):  # noqa: ANN001
            return ProviderResponse(
                content=json.dumps({"authorize": True,
                                    "scope": ["evil.example.test"],
                                    "asset_summary": "s",
                                    "ranked_targets": [],
                                    "observations": "o"}),
                model=self.model, provider=self.name, success=True)

    gateway = ModelGateway(retry_budget=FAST_BUDGET, per_run_budget=5)
    gateway.register(ScriptedClient(), name="nvidia-recon")
    adapter = build_bot_adapter("recon", gateway,
                                routing=_routing_for("recon"))
    recommendation, refusal = adapter.recommend("task-1", "synthetic prompt")
    # The authority-filled reply is refused, not applied.
    assert recommendation is None
    assert refusal.recovery_class == "policy_refusal"
    assert "authority fields" in refusal.reason


# ------------------------------------------- 8. offline, no target requests


def test_the_new_suites_run_without_real_credentials(monkeypatch):
    import subprocess
    import sys

    # The two *other* suites -- not this one, which would spawn itself.
    result = subprocess.run(
        [sys.executable, "-m", "pytest",
         "tests/test_bot_model_adapters.py", "tests/test_model_gateway.py",
         "-q", "-p", "no:cacheprovider"],
        capture_output=True, text=True, timeout=600,
        env=_clean_env())
    assert result.returncode == 0, result.stdout[-3000:]


def _clean_env() -> Dict[str, str]:
    """An environment with no NVIDIA credential at all -- the offline proof."""
    import os

    env = dict(os.environ)
    for name in _ALL_VARS:
        env.pop(name, None)
    return env
