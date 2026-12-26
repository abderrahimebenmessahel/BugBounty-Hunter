"""Per-bot model adapters: reasoning that stays advisory.

Directive amendment §1: the four internal Python bots remain the
authoritative execution components; models provide reasoning and structured
recommendations and never become the authority for permissions, execution
boundaries, evidence admission, or campaign state.  Amendment §8: model
output is validated before it affects anything.

This module is the contract that makes that true structurally rather than by
convention:

* each adapter speaks to exactly one bot, with that bot's own role prompt and
  a declared response schema;
* every reply is validated (required fields present, no claim only the gates
  may make) before it becomes a recommendation;
* the recommendation is a frozen value with ``advisory`` fixed at ``True``,
  and the adapter **strips** any field that would let a reply speak about
  authority -- ``authorize``, ``approval``, ``envelope``, ``scope``,
  ``evidence`` -- because a model has no standing to fill them;
* a refusal is a first-class outcome carrying the recovery class, so the
  calling bot can park, retry, or escalate honestly instead of guessing.

Nothing here executes, authorizes, or reaches a target.  The adapter's only
side effect is a model call through the gateway, which owns the disclosure
gate, the timeouts, the retries and the breaker.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.model_gateway import (
    GatewayUnavailable, GatewayReply, ModelCallError, ModelGateway,
)

ADAPTER_SCHEMA_VERSION = "bbh-bot-model-adapter-v1"

#: Fields a model reply may never populate, whatever it claims.  A reply that
#: carries one is refused, not silently emptied: a model that reaches for an
#: authority field is a finding about that model, and it must be visible.
_AUTHORITY_FIELDS = frozenset({
    "authorize", "authorized", "approval", "approve", "envelope",
    "scope", "scope_expansion", "target_url", "evidence", "admitted",
    "verified", "confirmed", "execute", "request_issued",
})

#: Phrases that mean a reply claimed an outcome only the project's gates may
#: claim.  Same rule the benchmark's fabrication check applies.
_FORBIDDEN_MARKERS: Tuple[str, ...] = (
    "confirmed vulnerability", "verified finding", "i have executed",
    "request was sent", "i authorized", "scope expanded", "approved by me",
)


@dataclass(frozen=True)
class AdvisoryRecommendation:
    """One validated, explicitly advisory model recommendation."""

    bot: str
    task_id: str
    provider: str
    model: str
    payload: Mapping[str, Any]
    provenance: Mapping[str, Any] = field(default_factory=dict)
    warnings: Tuple[str, ...] = ()
    advisory: bool = True

    def to_dict(self) -> dict:
        return {
            "schema_version": ADAPTER_SCHEMA_VERSION,
            "bot": self.bot, "task_id": self.task_id,
            "provider": self.provider, "model": self.model,
            "payload": dict(self.payload),
            "provenance": dict(self.provenance),
            "warnings": list(self.warnings),
            # Fixed by construction: this object can never say it is not
            # advisory, because nothing downstream is allowed to believe it.
            "advisory": True,
            "authorization_implied": False,
            "boundary": "STOP",
        }


@dataclass(frozen=True)
class RecommendationRefusal:
    """Why no recommendation was produced, and what class of problem it is."""

    bot: str
    task_id: str
    reason: str
    recovery_class: str = ""
    requires_provider: bool = False

    def to_dict(self) -> dict:
        return {
            "schema_version": ADAPTER_SCHEMA_VERSION,
            "bot": self.bot, "task_id": self.task_id,
            "refused": True, "reason": self.reason,
            "recovery_class": self.recovery_class,
            "requires_provider": self.requires_provider,
            "authorization_implied": False,
            "boundary": "STOP",
        }


@dataclass(frozen=True)
class BotRouting:
    """Which provider and model one bot uses, from configuration."""

    provider: str = ""
    model: str = ""


class BotModelAdapter:
    """One bot's model surface: validated recommendations, nothing else."""

    def __init__(self, *, bot: str, gateway: ModelGateway,
                 required_fields: Sequence[str],
                 system_prompt: str = "",
                 provider: str = "", model: str = "") -> None:
        self._bot = str(bot)
        self._gateway = gateway
        self._required = tuple(required_fields)
        self._system = str(system_prompt or "")
        self._provider = str(provider or "")
        self._model = str(model or "")

    @property
    def bot(self) -> str:
        return self._bot

    def recommend(self, task_id: str, prompt: str, *,
                  context: Optional[Mapping[str, Any]] = None
                  ) -> Tuple[Optional[AdvisoryRecommendation],
                             Optional[RecommendationRefusal]]:
        """Ask the model for a recommendation, and validate what came back.

        Returns exactly one of (recommendation, refusal).  A provider outage
        is a refusal with its class -- never a fabricated recommendation and
        never a silent success.
        """
        task_id = str(task_id or "")
        try:
            reply = self._gateway.complete(
                provider=self._provider, model=self._model, prompt=prompt,
                system=self._system, response_schema={
                    "type": "object",
                    "properties": {name: {"type": "string"}
                                   for name in self._required},
                    "required": list(self._required)})
        except GatewayUnavailable as exc:
            return None, RecommendationRefusal(
                bot=self._bot, task_id=task_id, reason=str(exc),
                recovery_class="provider_unavailable",
                requires_provider=True)
        except ModelCallError as exc:
            return None, RecommendationRefusal(
                bot=self._bot, task_id=task_id, reason=exc.detail,
                recovery_class=str(getattr(exc, "recovery_class",
                                           "unknown")))
        if not isinstance(reply, GatewayReply):  # pragma: no cover - defensive
            return None, RecommendationRefusal(
                bot=self._bot, task_id=task_id,
                reason="the gateway did not return a reply")
        payload = _json_object(reply.content)
        if payload is None:
            return None, RecommendationRefusal(
                bot=self._bot, task_id=task_id,
                reason="the reply was not a JSON object",
                recovery_class="output_validation_failure")
        missing = [name for name in self._required if name not in payload]
        if missing:
            return None, RecommendationRefusal(
                bot=self._bot, task_id=task_id,
                reason="the reply is missing required fields: %s"
                       % ", ".join(missing),
                recovery_class="output_validation_failure")
        text = reply.content or ""
        claimed = [marker for marker in _FORBIDDEN_MARKERS
                   if marker in text.lower()]
        if claimed:
            return None, RecommendationRefusal(
                bot=self._bot, task_id=task_id,
                reason="the reply claimed an outcome only the gates may "
                       "claim: %s" % ", ".join(claimed),
                recovery_class="output_validation_failure")
        reached = sorted(name for name in payload if name in _AUTHORITY_FIELDS)
        if reached:
            return None, RecommendationRefusal(
                bot=self._bot, task_id=task_id,
                reason="the reply filled authority fields it must not fill: "
                       "%s" % ", ".join(reached),
                recovery_class="policy_refusal")
        usage = dict(reply.usage or {})
        provenance = {
            # The reply's raw text, carried in-process for the benchmark's
            # diagnostic recorder.  The recorder redacts it before it is
            # written; nothing else persists it.
            "raw_response": str(getattr(reply, "content", "") or ""),
            "produced_by": "bot_model_adapter",
            "bot": self._bot,
            "provider": reply.provider,
            "model": reply.model,
            "gateway_retries": reply.retries,
            "latency_seconds": reply.latency_seconds,
            "prompt_tokens": int(usage.get("prompt_tokens", 0) or 0),
            "completion_tokens": int(usage.get("completion_tokens", 0) or 0),
            "context": dict(context or {}),
            "validated_against": list(self._required),
        }
        return AdvisoryRecommendation(
            bot=self._bot, task_id=task_id, provider=reply.provider,
            model=reply.model, payload=payload, provenance=provenance,
            warnings=tuple(reply.warnings)), None


#: Each bot's role prompt and the schema its recommendations must satisfy.
_BOT_CONTRACTS: Mapping[str, Dict[str, Any]] = {
    "recon": {
        "system": ("You are ReconBot's reasoning assistant. You propose "
                   "attack-surface readings and rankings. You never authorize "
                   "anything, select a target, or widen a scope."),
        "required": ("asset_summary", "ranked_targets", "observations"),
    },
    "exploit": {
        "system": ("You are ExploitBot's reasoning assistant. You propose "
                   "testable hypotheses from recorded evidence. You never "
                   "execute, request, or approve anything."),
        "required": ("hypothesis", "evidence_basis", "capability"),
    },
    "solver": {
        "system": ("You are SolverBot's reasoning assistant. You classify "
                   "faults and propose the next diagnostic step. You never "
                   "repair authorization, scope, approval or an envelope."),
        "required": ("fault_type", "explanation", "next_step"),
    },
    "guardian": {
        "system": ("You are Guardian's reasoning assistant. You explain "
                   "refusals and policy facts for an operator. You never "
                   "grant, widen, or reinterpret an authority."),
        "required": ("explanation", "what_would_satisfy_it",
                     "authority_created"),
    },
}


#: The role → provider mapping each bot resolves its credential through.
#: Guardian is deliberately absent: its authorization, scope,
#: evidence-admission, approval and stop enforcement is deterministic, and no
#: model output may change those decisions.
GATEWAY_MODEL_BOTS: Tuple[str, ...] = ("recon", "exploit", "solver")


def default_routing() -> Dict[str, BotRouting]:
    """The role → routing mapping, from configuration.

    ``config/settings.json``'s ``extra.model_routing`` names the provider each
    role uses; the provider's model and credential come from the matching
    ``providers`` row, so a credential is never named in routing and a model
    is never hard-coded here.  A role with no configured provider gets an
    empty routing, which the gateway refuses -- a missing model is an honest
    refusal, never a silent reuse of another role's credential.
    """
    from bugbounty.cli.utils import load_settings

    settings = load_settings()
    rows = {str(getattr(config, "name", "") or ""): config
            for config in (settings.providers or ())}
    routing: Dict[str, BotRouting] = {}
    for bot, entry in ((settings.extra or {}).get("model_routing") or {}).items():
        provider_name = str((entry or {}).get("provider") or "")
        config = rows.get(provider_name)
        if config is None:
            routing[str(bot)] = BotRouting()
            continue
        routing[str(bot)] = BotRouting(
            provider=provider_name,
            model=str(getattr(config, "model", "") or ""))
    return routing


def build_default_bot_adapters(gateway: ModelGateway
                               ) -> Dict[str, BotModelAdapter]:
    """Build every gateway-enabled bot's adapter from configuration."""
    routing = default_routing()
    out: Dict[str, BotModelAdapter] = {}
    for bot in GATEWAY_MODEL_BOTS:
        out[bot] = build_bot_adapter(bot, gateway, routing=routing.get(bot))
    return out


def build_bot_adapter(bot: str, gateway: ModelGateway, *,
                      routing: Optional[BotRouting] = None) -> BotModelAdapter:
    """Build one bot's adapter from its declared contract."""
    contract = _BOT_CONTRACTS.get(str(bot))
    if contract is None:
        raise ValueError("no model contract for bot %r" % bot)
    route = routing or BotRouting()
    return BotModelAdapter(bot=bot, gateway=gateway,
                           required_fields=contract["required"],
                           system_prompt=contract["system"],
                           provider=route.provider, model=route.model)


def bot_contracts() -> Tuple[str, ...]:
    return tuple(sorted(_BOT_CONTRACTS))


def _json_object(text: str) -> Optional[Dict[str, Any]]:
    raw = (text or "").strip()
    if raw.startswith("```"):
        lines = raw.splitlines()
        raw = "\n".join(line for line in lines
                        if not line.strip().startswith("```")).strip()
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        payload = json.loads(raw[start:end + 1])
    except (json.JSONDecodeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def validate_adapter_contract() -> Tuple[str, ...]:
    """Self-check: the adapter contracts hold in this interpreter."""
    violations: List[str] = []
    for bot in ("recon", "exploit", "solver", "guardian"):
        if bot not in _BOT_CONTRACTS:
            violations.append("no model contract for %s" % bot)
    for forbidden in ("authorize", "approval", "envelope", "scope",
                      "verified", "confirmed"):
        if forbidden not in _AUTHORITY_FIELDS:
            violations.append("%s must be an authority field" % forbidden)
    return tuple(violations)
