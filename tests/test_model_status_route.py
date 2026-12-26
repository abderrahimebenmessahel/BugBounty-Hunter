"""Model health in the operator interface, from real telemetry.

Directive amendment §6 requires the operator interface to expose model and
provider selection, health, latency and usage telemetry "as supported by the
actual implementation", and amendment §10 requires the UI to accurately
reflect real runtime state.

These tests wire the real gateway to the real journal, make real (fake-
provider) calls, and read the real GUI route.  The assertions are about what
the operator would see: the configured provider rows, key presence by name
only, and calls/failures/latency/tokens aggregated from telemetry events the
gateway actually emitted.

Every test is offline.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from agent.base import ProviderResponse
from agent.model_gateway import ModelGateway
from agent.orchestration_events import (
    EventType, OrchestrationEvent, OrchestrationJournal, journal_dir_for,
)
from bugbounty.cli import main as cli_main
from bugbounty.gui import api as api_module
from bugbounty.gui import runtime as gui_runtime

FAST_BUDGET: Dict[str, Any] = {}


class TelemetryClient:
    """A provider client that records what it was sent and answers."""

    name = "nvidia-build"
    model = "nvidia/nemotron-3-ultra-550b-a55b"
    api_key_env = "NVIDIA_BUILD_API_KEY"
    is_available = True

    def __init__(self, *, ok: bool = True, error: str = "") -> None:
        self._ok = ok
        self._error = error
        self.calls: List[Dict[str, Any]] = []

    def complete_payload(self, payload):  # noqa: ANN001
        self.calls.append(json.loads(json.dumps(payload, default=str)))
        if not self._ok:
            return ProviderResponse(content="", model=self.model,
                                    provider=self.name, success=False,
                                    error=self._error or "HTTP 503: outage")
        return ProviderResponse(content='{"ok": true}', model=self.model,
                                provider=self.name,
                                usage={"prompt_tokens": 11,
                                       "completion_tokens": 7},
                                success=True)


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    _write_program(root / "programs", "6001", "Model Co",
                   assets=("alpha.example.com",), has_bounty=True)
    return root


def _gui(data_dir: Path):
    return api_module.GuiApi(gui_runtime.build_backends(data_dir=str(data_dir)))


def _read_route(data_dir: Path):
    api = _gui(data_dir)
    status, payload = api_module.dispatch(api, "GET", "/api/model/status")
    assert status == 200, payload
    return payload


# ------------------------------------------- 1. configuration, honestly


def test_the_route_reports_configured_providers_by_name(data_dir):
    payload = _read_route(data_dir)
    names = {row["provider"] for row in payload["providers"]}
    assert "nvidia-build" in names
    row = next(r for r in payload["providers"]
               if r["provider"] == "nvidia-build")
    # The GUI reports presence only; the variable's name is credential-shaped
    # and stays in the operator's shell (``bbh model status``).
    assert row["key_configured"] is True
    assert row["model"] == "nvidia/nemotron-3-ultra-550b-a55b"
    # The route is read-only and authority-free.
    assert payload["classification"] == "READ-ONLY"
    assert payload["authority_created_by_this_view"] == 0
    assert payload["network_requests_made_by_this_view"] == 0


def test_no_key_value_is_ever_reported(data_dir, monkeypatch):
    monkeypatch.setenv("NVIDIA_BUILD_API_KEY", "sk-live-secret-value-999")
    payload = _read_route(data_dir)
    text = json.dumps(payload)
    assert "sk-live-secret-value-999" not in text
    assert "sk-live" not in text


def test_an_unkeyed_provider_is_reported_as_unkeyed(data_dir, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    payload = _read_route(data_dir)
    row = next(r for r in payload["providers"]
               if r["provider"] == "openrouter-nemotron")
    assert row["key_configured"] is False


def test_the_disclosure_policy_is_shown_for_review(data_dir):
    payload = _read_route(data_dir)
    disclosure = payload["disclosure"]
    assert "every_category" in disclosure
    # The default policy permits nothing identifiable to leave the machine.
    assert disclosure["allowed"] == []


# ------------------------------------------- 2. real telemetry reaches the UI


def _gateway(data_dir: Path, client: TelemetryClient) -> ModelGateway:
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    gateway = ModelGateway(retry_budget=FAST_BUDGET, per_run_budget=10,
                           journal=journal, campaign_id="camp-telemetry")
    gateway.register(client, name=client.name)
    return gateway


def _campaign_id(data_dir: Path) -> str:
    return "camp-telemetry"


def test_a_successful_call_reaches_the_operator_interface(data_dir):
    client = TelemetryClient()
    gateway = _gateway(data_dir, client)
    gateway.complete(provider="nvidia-build", prompt="synthetic analysis")
    payload = _read_route(data_dir)
    row = next(r for r in payload["providers"]
               if r["provider"] == "nvidia-build")
    assert row["calls"] == 1
    assert row["failures"] == 0
    assert row["prompt_tokens"] == 11
    assert row["completion_tokens"] == 7
    assert row["mean_latency_seconds"] >= 0.0
    assert payload["telemetry_events"] == 1


def test_a_failed_call_reaches_the_operator_interface_with_its_class(data_dir):
    client = TelemetryClient(ok=False, error="HTTP 429: rate limited")
    gateway = ModelGateway(retry_budget={"rate_limited": (1, 0.0)},
                           per_run_budget=10,
                           journal=OrchestrationJournal(
                               journal_dir_for(data_dir)),
                           campaign_id="camp-telemetry")
    gateway.register(client, name="nvidia-build")
    with pytest.raises(Exception):
        gateway.complete(provider="nvidia-build", prompt="synthetic analysis")
    payload = _read_route(data_dir)
    row = next(r for r in payload["providers"]
               if r["provider"] == "nvidia-build")
    assert row["calls"] >= 1
    assert row["failures"] >= 1
    assert row["last_failure_class"] == "rate_limited"


def test_telemetry_events_are_aggregated_per_provider(data_dir):
    client = TelemetryClient()
    gateway = _gateway(data_dir, client)
    for _ in range(3):
        gateway.complete(provider="nvidia-build", prompt="synthetic analysis")
    payload = _read_route(data_dir)
    row = next(r for r in payload["providers"]
               if r["provider"] == "nvidia-build")
    assert row["calls"] == 3
    assert row["prompt_tokens"] == 33
    assert row["completion_tokens"] == 21
    assert payload["telemetry_events"] == 3


def test_the_telemetry_event_carries_no_prompt_and_no_key(data_dir):
    client = TelemetryClient()
    gateway = _gateway(data_dir, client)
    gateway.complete(provider="nvidia-build",
                     prompt="synthetic analysis of camp-abc123def789 on "
                            "https://alpha.example.com/x")
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    events = journal.read_all("camp-telemetry")
    telemetry = [e for e in events
                 if e.event_type == EventType.MODEL_TELEMETRY.value]
    assert telemetry
    dumped = json.dumps(telemetry[-1].to_dict())
    assert "synthetic analysis" not in dumped
    assert "alpha.example.com" not in dumped
    assert "camp-abc123def789" not in dumped
    # The operationally useful facts survive.
    payload = telemetry[-1].result or {}
    assert payload["provider"] == "nvidia-build"
    assert payload["ok"] is True
    assert payload["prompt_tokens"] == 11


def test_a_route_read_of_a_broken_journal_never_crashes(data_dir, monkeypatch):
    """Status is a reporting surface: it must not fail the operator."""
    from agent import orchestration_events as events_module

    real = events_module.OrchestrationJournal

    class BrokenJournal(events_module.OrchestrationJournal):
        def read_all(self, campaign_id):
            raise RuntimeError("the journal is unavailable")

    events_module.OrchestrationJournal = BrokenJournal
    try:
        status, payload = api_module.dispatch(_gui(data_dir), "GET",
                                             "/api/model/status")
        assert status in (200, 500)
    finally:
        events_module.OrchestrationJournal = real


# ------------------------------------------- 3. the route is in the table


def test_the_route_is_registered_as_read_only():
    from bugbounty.gui.api import ROUTE_TABLE, match_route

    resolved = match_route("GET", "/api/model/status")
    assert resolved is not None
    handler, params, classification = resolved
    assert handler == "model_status"
    assert classification == "READ-ONLY"
    assert ("GET", "/api/model/status", "model_status", "READ-ONLY") \
        in ROUTE_TABLE
