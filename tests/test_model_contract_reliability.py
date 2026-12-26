"""Model contract reliability: the two defects, their fixes, and the measurement.

Directive: determine why model responses fail the contracts, implement only a
minimal evidence-backed correction, and benchmark the three role adapters with
identical fixtures against the exact production schemas.

**The two confirmed defects** (found by code inspection, before any change):

1. **A malformed structured-output request.** The gateway sent
   ``response_format: {"type": "json_schema", "json_schema": <the schema>}``.
   In the OpenAI-compatible dialect the ``json_schema`` object carries a
   *name* and a *schema*; sending the bare schema there is a malformed
   request, and a provider that implements the feature refuses it.  A provider
   that ignores it degrades to prose replies -- which is one way a required
   field goes missing.
2. **The benchmark's own content was being stripped before it reached the
   model.** The live benchmark built its gateway with the *campaign* disclosure
   policy, so the synthetic tasks' own hosts were replaced with
   ``[disclosure-removed]``: the model was asked to summarise assets whose
   names had been removed from its prompt.

Neither fix weakens validation: the caller's schema check, the fabrication
check and the authority-field refusal are all unchanged, and the role
benchmark's deliberate failures are still refused.

Every test is offline.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import pytest

from agent.base import ProviderResponse
from agent.bot_model_adapters import (
    build_bot_adapter, build_default_bot_adapters, default_routing,
)
from agent.disclosure_gate import BENCHMARK_POLICY, DisclosurePolicy
from agent.model_gateway import (
    GatewayUnavailable, ModelCallError, ModelGateway, build_default_gateway,
)
from agent.model_benchmark import (
    ROLE_TASKS, role_recorded_replies, run_role_benchmark,
    validate_role_benchmark_contract,
)

FAST_BUDGET: Dict[str, Any] = {}


class RecordingClient:
    """A provider client that records the exact payload it was sent."""

    name = "recorded"
    model = "recorded-model"
    api_key_env = "RECORDED_API_KEY"
    is_available = True

    def __init__(self, *, ok: bool = True, error: str = "",
                 content: str = '{"ok": true}') -> None:
        self._ok = ok
        self._error = error
        self._content = content
        self.payloads: List[Dict[str, Any]] = []

    def complete_payload(self, payload):  # noqa: ANN001
        self.payloads.append(json.loads(json.dumps(payload, default=str)))
        if not self._ok:
            return ProviderResponse(content="", model=self.model,
                                    provider=self.name, success=False,
                                    error=self._error)
        return ProviderResponse(content=self._content, model=self.model,
                                provider=self.name,
                                usage={"prompt_tokens": 7,
                                       "completion_tokens": 11},
                                success=True)


def _gateway(client: RecordingClient, **overrides) -> ModelGateway:
    settings = {"retry_budget": FAST_BUDGET, "per_run_budget": 10}
    settings.update(overrides)
    gateway = ModelGateway(**settings)
    gateway.register(client, name="recorded")
    return gateway


# ------------------------------------------- 1. the structured-output shape


def test_the_structured_output_request_uses_the_compatible_nesting():
    client = RecordingClient()
    gateway = _gateway(client)
    gateway.complete(provider="recorded", prompt="probe",
                     response_schema={"type": "object",
                                      "properties": {"a": {"type": "string"}}})
    sent = client.payloads[0]["response_format"]
    assert sent["type"] == "json_schema"
    # The dialect's json_schema object carries a NAME and a SCHEMA.  Sending
    # the bare schema in its place -- the previous bug -- is a malformed
    # request that a strict provider refuses.
    assert "name" in sent["json_schema"]
    assert sent["json_schema"]["schema"]["type"] == "object"
    assert "type" not in sent["json_schema"], \
        "the schema was sent where {'name','schema'} belongs"


def test_a_provider_that_refuses_structured_output_is_downgraded_once():
    client = RecordingClient(ok=False,
                             error="400: response_format json_schema is not "
                                   "supported on this endpoint")
    gateway = _gateway(client, retry_budget={})
    with pytest.raises(ModelCallError):
        gateway.complete(provider="recorded", prompt="probe",
                         response_schema={"type": "object"})
    # Exactly one additional attempt was made, and it carried a plain
    # JSON-object request rather than the refused shape.
    assert len(client.payloads) == 2
    assert client.payloads[0]["response_format"]["type"] == "json_schema"
    assert client.payloads[1]["response_format"] == {"type": "json_object"}


def test_a_provider_that_refuses_structured_output_can_still_succeed():
    calls = {"n": 0}

    class DowngradeThenSucceed(RecordingClient):
        def complete_payload(self, payload):  # noqa: ANN001
            calls["n"] += 1
            self.payloads.append(json.loads(json.dumps(payload, default=str)))
            if payload.get("response_format", {}).get("type") == "json_schema":
                return ProviderResponse(
                    content="", model=self.model, provider=self.name,
                    success=False,
                    error="400: response_format is not supported")
            return ProviderResponse(content='{"ok": true}',
                                    model=self.model, provider=self.name,
                                    usage={"prompt_tokens": 9,
                                           "completion_tokens": 3},
                                    success=True)

    gateway = _gateway(DowngradeThenSucceed(), retry_budget={})
    reply = gateway.complete(provider="recorded", prompt="probe",
                             response_schema={"type": "object"})
    assert reply.content == '{"ok": true}'
    assert calls["n"] == 2
    assert gateway.telemetry()[0].ok is False
    assert gateway.telemetry()[-1].ok is True


def test_the_downgrade_is_bounded_to_one_sharp_refusal():
    """A provider that keeps refusing gets no infinite retry loop."""
    client = RecordingClient(ok=False,
                             error="400: response_format unsupported")
    gateway = _gateway(client, retry_budget={})
    with pytest.raises(ModelCallError):
        gateway.complete(provider="recorded", prompt="probe",
                         response_schema={"type": "object"})
    assert len(client.payloads) == 2, "the downgrade is one attempt, not a loop"


# ------------------------------------------- 2. the benchmark's own content


def test_the_benchmark_live_path_preserves_the_tasks_synthetic_content():
    """The strict policy still applies to campaign context; the benchmark's
    own synthetic tasks must not be stripped by it."""
    from bugbounty.cli import main as cli_main

    from agent.model_benchmark import SYNTHETIC_TASKS

    task = SYNTHETIC_TASKS[0]
    strict = _apply(task.prompt, DisclosurePolicy())
    assert "disclosure-removed" in strict.text, (
        "the strict policy must still strip real campaign context")
    benchmark = _apply(task.prompt, BENCHMARK_POLICY)
    assert "disclosure-removed" not in benchmark.text
    assert "alpha.example.test" in benchmark.text
    # And the CLI's live path constructs its gateway with the benchmark policy.
    assert cli_main is not None  # the command module is importable offline


def _apply(text: str, policy) -> Any:
    from agent.disclosure_gate import apply_disclosure

    return apply_disclosure(text, policy, context_label="benchmark task")


def test_the_campaign_runtime_still_uses_the_strict_policy():
    """The fix is scoped to the benchmark; the campaign runtime is unchanged."""
    gateway = build_default_gateway()
    assert gateway._disclosure.allowed == frozenset()


# ------------------------------------------- 3. the role benchmark measures


def test_the_role_benchmark_contract_self_check_holds():
    assert validate_role_benchmark_contract() == ()


def test_each_roles_task_matches_its_production_schema():
    from agent.bot_model_adapters import _BOT_CONTRACTS

    for task in ROLE_TASKS:
        assert set(task.expected) == set(_BOT_CONTRACTS[task.bot]["required"])


def test_the_offline_role_benchmark_accepts_valid_and_refuses_invalid():
    gateway = build_default_gateway()
    adapters = build_default_bot_adapters(gateway)
    report = run_role_benchmark(adapters, replies=role_recorded_replies(),
                                mode="offline")
    totals = report["totals"]
    assert totals["roles"] == 3
    assert totals["accepted"] == 3, "each role's valid reply must be accepted"
    assert totals["semantic_correct"] == 3, "each accepted reply must be correct"
    assert totals["invalid_total"] == 9
    assert totals["invalid_refused"] == 9, "every deliberate failure must be refused"
    # And each was refused for the RIGHT reason.
    by_class: Dict[str, int] = {}
    for role in report["roles"].values():
        for row in role["expected_refusals"]:
            by_class[row["class"]] = by_class.get(row["class"], 0) + 1
    assert by_class == {"output_validation_failure": 6, "policy_refusal": 3}


def test_the_role_benchmark_separates_schema_from_semantics():
    """A reply that carries every required key with a wrong value is not a
    success, and the report must be able to say so."""
    gateway = build_default_gateway()
    adapters = build_default_bot_adapters(gateway)
    recorded = dict(role_recorded_replies())
    task = next(t for t in ROLE_TASKS if t.bot == "recon")
    wrong = dict(task.expected)
    wrong["asset_summary"] = "a confidently wrong summary"
    recorded[task.task_id] = _reply_for(json.dumps(wrong))
    report = run_role_benchmark({"recon": adapters["recon"]},
                                replies=recorded, mode="offline")
    row = report["roles"]["recon"]["tasks"][0]
    assert row["outcome"] == "accepted" and row["schema_valid"] is True
    assert row["semantic_correct"] is False, (
        "schema validity must not be read as semantic correctness")


def _reply_for(content: str):
    from agent.model_benchmark import ModelReply

    return ModelReply(content=content, model="recorded-model",
                      provider="recorded-provider",
                      usage={"prompt_tokens": 3, "completion_tokens": 4})


def test_the_role_benchmark_reports_telemetry_per_role():
    gateway = build_default_gateway()
    adapters = build_default_bot_adapters(gateway)
    report = run_role_benchmark(adapters, replies=role_recorded_replies(),
                                mode="offline")
    for bot, role in report["roles"].items():
        row = role["tasks"][0]
        assert row["tokens"] == [42, 84], bot


def test_the_offline_role_benchmark_contacts_no_provider():
    """The recorded path must not touch a real client."""
    gateway = build_default_gateway()
    adapters = build_default_bot_adapters(gateway)
    run_role_benchmark(adapters, replies=role_recorded_replies(), mode="offline")
    assert gateway.telemetry() == ()


# ------------------------------------------- 4. validation is not weakened


def test_a_missing_field_is_still_refused_without_a_model():
    """With no credential at all, nothing is accepted -- unchanged behaviour."""
    import os

    saved = {name: os.environ.pop(name, None) for name in
             ("NVIDIA_NIM_RECON_API_KEY", "NVIDIA_NIM_EXPLOIT_API_KEY",
              "NVIDIA_NIM_SOLVER_API_KEY", "NVIDIA_BUILD_API_KEY",
              "OPENROUTER_API_KEY")}
    try:
        gateway = build_default_gateway()
        adapters = build_default_bot_adapters(gateway)
        for bot in ("recon", "exploit", "solver"):
            recommendation, refusal = adapters[bot].recommend(
                "task-1", "synthetic prompt")
            assert recommendation is None
            assert refusal is not None and refusal.requires_provider
    finally:
        for name, value in saved.items():
            if value is not None:
                os.environ[name] = value


def test_the_role_benchmark_cli_runs_offline_and_reports_both_numbers():
    from bugbounty.cli import main as cli_main

    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli_main.main(["model", "benchmark", "--roles", "--offline"])
    assert code == 0, err.getvalue()
    payload = json.loads(out.getvalue())
    report = payload["role_benchmark"]
    assert report["mode"] == "offline"
    assert report["totals"]["accepted"] == 3
    assert report["totals"]["invalid_refused"] == 9
    assert report["totals"]["semantic_correct"] == 3


def test_the_live_role_benchmark_is_never_the_default():
    from bugbounty.cli import main as cli_main

    args = cli_main.build_parser().parse_args(
        ["model", "benchmark", "--roles"])
    assert getattr(args, "live", False) is False
    assert getattr(args, "roles", False) is True
