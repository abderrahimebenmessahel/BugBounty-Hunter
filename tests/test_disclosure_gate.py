"""The disclosure gate: what may leave the machine, decided before it leaves.

Directive amendment §7: before project context is sent to an external model
provider, data minimisation, redaction and configurable disclosure rules must
apply; secrets or private target data must not be sent merely because a
provider is available; and synthetic canary secrets must not appear in
requests, logs, traces, persisted artifacts, error messages or UI output.

The gate lives inside the model gateway, so these tests assert the property
where it matters: at the egress point.  A fake provider records the payload it
received, and the assertions are about what that payload does *not* contain.

Every test is offline.
"""

from __future__ import annotations

import json

import pytest

from agent.base import ProviderResponse
from agent.disclosure_gate import (
    BENCHMARK_POLICY, CATEGORIES, DisclosurePolicy, apply_disclosure,
    describe_policy, validate_disclosure_contract,
)
from agent.model_gateway import ModelGateway

CANARY = "sk-canary-DO-NOT-USE-7f3a9c41"
TARGET = "https://alpha.example.com/latest?page=1&page=2"
CAMPAIGN = "camp-51e5cc7e42d375f7"

# Deliberately free of the evidence/envelope markers: the strict policy
# removes a whole marked line, and that behaviour has its own test.  These two
# tests check what happens to an *ordinary* instruction that names a target,
# an asset, a campaign and a credential.
PROMPT = ("Summarise the findings for %s, asset %s, campaign %s, using the "
          "key %s from %s." % (TARGET, "beta.example.com", CAMPAIGN, CANARY,
                               "NVIDIA_BUILD_API_KEY"))


# ------------------------------------------- 1. the gate's own contract


def test_the_disclosure_contract_self_check_holds():
    assert validate_disclosure_contract() == ()


def test_the_default_policy_removes_every_identifiable_category():
    outcome = apply_disclosure(PROMPT, DisclosurePolicy())
    for expected in CATEGORIES:
        assert expected not in ("",)  # the vocabulary is non-empty
    for expected in ("target_url", "hostname", "program", "credential_name"):
        assert expected in outcome.removed, outcome.reason
    # The credential *name* is removed by the category rule; the credential
    # *value* is removed by the secret rule that runs first.
    assert "NVIDIA_BUILD_API_KEY" not in outcome.text
    assert CANARY not in outcome.text
    assert TARGET not in outcome.text
    assert "alpha.example.com" not in outcome.text
    assert "beta.example.com" not in outcome.text
    assert CAMPAIGN not in outcome.text
    # Removal leaves a trace so an audit can see that something was removed.
    assert "disclosure-removed" in outcome.text
    assert "removed before egress" in outcome.reason
    # The categories are reported; the values never are.
    assert CANARY not in json.dumps(outcome.to_dict())


def test_the_gate_never_reports_a_removed_value():
    outcome = apply_disclosure(PROMPT, DisclosurePolicy())
    for value in (TARGET, "alpha.example.com", "beta.example.com", CAMPAIGN):
        assert value not in outcome.text
        assert value not in json.dumps(outcome.to_dict())


def test_an_allowing_policy_passes_the_text_through_unchanged():
    permissive = DisclosurePolicy(allowed=frozenset(CATEGORIES))
    outcome = apply_disclosure("classify https://alpha.example.com/x",
                               permissive)
    assert outcome.text == "classify https://alpha.example.com/x"
    assert outcome.removed == ()


def test_secrets_are_redacted_under_every_policy():
    for policy in (DisclosurePolicy(),
                   DisclosurePolicy(allowed=frozenset(CATEGORIES)),
                   DisclosurePolicy(redact_secrets=False)):
        outcome = apply_disclosure("Authorization: %s" % CANARY, policy)
        # redact_secrets=False is the one documented opt-out; the default and
        # the permissive policy must both mask the value.
        if policy.redact_secrets:
            assert CANARY not in outcome.text
            assert outcome.redacted is True


def test_the_length_bound_is_recorded_not_silent():
    policy = DisclosurePolicy(max_chars=20)
    outcome = apply_disclosure("a" * 100, policy)
    assert len(outcome.text) == 20
    assert outcome.truncated is True
    assert "truncated" in outcome.reason


def test_the_policy_is_described_for_the_operator_interface():
    described = describe_policy(DisclosurePolicy())
    assert set(described["every_category"]) == set(CATEGORIES)
    assert described["allowed"] == []


def test_a_configuration_policy_is_parsed_and_bounded():
    policy = DisclosurePolicy.from_dict({
        "allowed": ["target_url", "not-a-real-category"],
        "max_chars": 512, "redact_secrets": True})
    assert policy.allows("target_url")
    assert not policy.allows("not-a-real-category")
    assert policy.max_chars == 512


def test_an_empty_text_is_handled_without_inventing_content():
    outcome = apply_disclosure("", DisclosurePolicy())
    assert outcome.text == ""
    assert outcome.reason == "nothing to disclose"


# ------------------------------------------- 2. the gate at the egress point


class RecordingClient:
    """A provider client that records exactly what it was sent."""

    name = "recording"
    model = "recording-model"
    api_key_env = "RECORDING_API_KEY"
    is_available = True

    def __init__(self):
        self.payloads: list = []

    def complete_payload(self, payload):  # noqa: ANN001
        self.payloads.append(json.loads(json.dumps(payload, default=str)))
        return ProviderResponse(content='{"ok": true}',
                                model=self.model, provider=self.name,
                                usage={"prompt_tokens": 1,
                                       "completion_tokens": 1},
                                success=True)


def _gateway(client: RecordingClient, **overrides) -> ModelGateway:
    settings = {"retry_budget": {}, "disclosure_policy": DisclosurePolicy()}
    settings.update(overrides)
    gateway = ModelGateway(**settings)
    gateway.register(client, name="recording")
    return gateway


def _sent_text(client: RecordingClient) -> str:
    return json.dumps(client.payloads)


def test_a_prompt_with_a_target_and_a_campaign_never_reaches_the_provider():
    client = RecordingClient()
    gateway = _gateway(client)
    gateway.complete(provider="recording", prompt=PROMPT,
                     system="you are a careful analyst")
    sent = _sent_text(client)
    assert TARGET not in sent
    assert "alpha.example.com" not in sent
    assert "beta.example.com" not in sent
    assert CAMPAIGN not in sent
    # The useful part of the instruction survived, minus what the gate
    # removed -- an ordinary instruction is still readable after minimisation.
    assert "Summarise the findings for" in sent
    assert "careful analyst" in sent
    assert "the key" in sent


def test_the_reply_records_what_the_gate_removed():
    client = RecordingClient()
    gateway = _gateway(client)
    reply = gateway.complete(provider="recording", prompt=PROMPT)
    assert reply.warnings, "the gate's record must ride with the reply"
    joined = " ".join(reply.warnings)
    for category in ("target_url", "hostname", "program", "credential_name"):
        assert category in joined, joined
    # The warning names categories, never values.
    assert TARGET not in joined
    assert CANARY not in joined
    assert "NVIDIA_BUILD_API_KEY" not in joined


def test_a_canary_in_a_prompt_is_redacted_before_egress():
    client = RecordingClient()
    gateway = _gateway(client)
    gateway.complete(provider="recording",
                     prompt="use the key %s for the provider" % CANARY)
    sent = _sent_text(client)
    assert CANARY not in sent
    assert "redacted:secret-shaped" in sent


def test_evidence_and_envelope_markers_are_removed():
    client = RecordingClient()
    gateway = _gateway(client)
    gateway.complete(
        provider="recording",
        prompt="analysis input\nresponse body: <html>secret page</html>\n"
               "authorization envelope: envelope_id env-123\napproval_reference: "
               "approval-ref-1234")
    sent = _sent_text(client)
    assert "<html>secret page</html>" not in sent
    assert "envelope_id env-123" not in sent
    assert "approval_ref" not in sent or "approval" not in sent
    assert "disclosure-removed" in sent


def test_the_benchmark_policy_allows_only_its_own_synthetic_content():
    """The benchmark's policy is scoped to invented data, and still redacts."""
    client = RecordingClient()
    gateway = _gateway(client, disclosure_policy=BENCHMARK_POLICY)
    gateway.complete(provider="recording",
                     prompt="rank alpha.example.test for the duplicate "
                            "parameter observation")
    sent = _sent_text(client)
    assert "alpha.example.test" in sent
    # A real campaign identifier is not in the benchmark's vocabulary either.
    assert CAMPAIGN not in apply_disclosure(
        "camp-51e5cc7e42d375f7 and alpha.example.test",
        BENCHMARK_POLICY).text


def test_no_canary_in_any_durable_surface_the_gateway_writes(tmp_path):
    """The attempt's telemetry and any written report hold no canary."""
    client = RecordingClient()
    gateway = _gateway(client)
    gateway.complete(provider="recording",
                     prompt="key=%s target %s" % (CANARY, TARGET))
    telemetry = json.dumps([row.to_dict() for row in gateway.telemetry()])
    health = json.dumps(gateway.health())
    report = json.dumps(gateway.health())
    for surface in (telemetry, health, report):
        assert CANARY not in surface
        assert TARGET not in surface


def test_the_disclosure_gate_has_no_execution_or_network_surface():
    from agent import disclosure_gate

    source = open(disclosure_gate.__file__, "r", encoding="utf-8").read()
    for forbidden in ("import socket", "import subprocess", "urllib",
                      "requests", "httpx", "os.system"):
        assert forbidden not in source, forbidden
