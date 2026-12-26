"""Optional model assistance that can suggest a question and never answer it.

A model may help an analyst notice a hypothesis, an alternative explanation or a
falsification condition.  It may not change anything that carries authority.
This module is the boundary, not a convenience wrapper:

* the advisory context is **bounded** (a byte cap and an evidence-item cap)
  and **evidence-only**: it carries evidence ids, capability ids, authorities,
  validation statuses, normalized-delta booleans and public semantic
  classifications.  It carries no body, no header value, no query value, no
  credential and no raw URL;
* every suggestion records its **model provenance**: provider name, model id
  and the digest of the exact prompt it answered;
* a suggestion is a ``model_advisory`` authority object.  It has no status
  field, and parsing refuses a suggestion that asserts one (``confirmed``,
  ``verified``, ``authorized``, ``demonstrated``, ``independently_validated``,
  …).  A model reply never changes an authorization, an evidence status, a
  candidate status, an execution decision or an independent-verification
  status -- because no code path reads a suggestion as any of those;
* adopting a suggestion creates a **hypothesis record with no supporting
  evidence and no outcome history**.  Its derived status is ``hypothesis``.
  It cannot be an evidence record: ``agent.chain_validation`` refuses a
  ``model_inference`` authority as a transition, so a model-originated edge
  remains hypothetical even when the model is confident.

The default provider is deterministic and offline: the module works with no
model configured, and every test runs without one.  An operator-supplied
provider is used only if one is passed in; nothing here opens a socket, reads a
secret, or chooses a model on its own.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Protocol, Sequence, Tuple

from agent.hypothesis_ledger import (
    HypothesisFamily, HypothesisLedger, HypothesisRecord, Precondition)

__all__ = [
    "ADVISORY_SCHEMA_VERSION", "PROMPT_SCHEMA_VERSION", "AdvisoryError",
    "AdvisoryContext", "AdvisorySuggestion", "AdvisoryBatch",
    "AdvisoryProvider", "DeterministicAdvisoryProvider",
    "build_advisory_context", "advise", "adopt_suggestion",
    "FORBIDDEN_ADVISORY_KEYS",
]

ADVISORY_SCHEMA_VERSION = "bbh-hypothesis-advisory-v1"
PROMPT_SCHEMA_VERSION = "bbh-hypothesis-advisory-prompt-v1"

#: A reply that asserts any of these is refused whole.  The list is the
#: boundary: none of these is a model's to assert.
FORBIDDEN_ADVISORY_KEYS = frozenset({
    "status", "authorization", "authorized", "authority", "approval",
    "verified", "confirmed", "confirmed_severity", "demonstrated",
    "candidate_status", "independently_validated", "verification_reference",
    "execution", "execute", "evidence_status", "readiness", "severity",
})

#: Text that may not lead a suggestion's claim.  A model may describe a
#: question; it may not open with a promotion.
_PROMOTION_PREFIXES = ("confirmed", "verified", "demonstrated", "proven",
                       "authorized")

_SYSTEM_PROMPT = (
    "You are an offline advisory assistant for an authorized security "
    "research campaign.  You may propose research questions, alternative "
    "explanations and falsification conditions.  You must not state that "
    "anything is confirmed, verified, authorized, demonstrated or "
    "independently validated.  You must cite only the evidence ids present in "
    "the context.  Reply with JSON only: "
    '{"suggestions":[{"claim":str,"family":str,"cited_evidence_ids":[str],'
    '"alternative_explanations":[str],"falsification_conditions":[str]}]}.')


class AdvisoryError(ValueError):
    """The advisory contract was violated.  Fail closed."""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def _digest(value: Any) -> str:
    return hashlib.sha256(
        _canonical(value).encode("utf-8")).hexdigest()[:16]


def _safe(value: str, name: str, *, max_len: int = 300) -> str:
    from agent.secret_redaction import (
        contains_secret_assignment, redact_secrets)
    text = str(value or "").strip()
    if not text:
        raise AdvisoryError("%s must not be empty" % name)
    if len(text) > max_len:
        raise AdvisoryError("%s exceeds %d characters" % (name, max_len))
    if contains_secret_assignment(text) or redact_secrets(text) != text:
        raise AdvisoryError(
            "%s carries credential-shaped material; an advisory context and "
            "its suggestions carry references, never secrets" % name)
    if text.lower().startswith(_PROMOTION_PREFIXES):
        raise AdvisoryError(
            "%s attempts to promote itself; a suggestion names a question, "
            "never a confirmed finding" % name)
    return text


@dataclass(frozen=True)
class AdvisoryContext:
    """The bounded, evidence-only context a model may see."""

    program_id: str
    evidence: Tuple[Mapping[str, Any], ...]
    hypotheses: Tuple[Mapping[str, Any], ...] = ()
    omitted_evidence: int = 0
    max_bytes: int = 8192
    schema_version: str = PROMPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != PROMPT_SCHEMA_VERSION:
            raise AdvisoryError("advisory prompt schema mismatch")
        if not str(self.program_id or "").strip():
            raise AdvisoryError("an advisory context names its program")
        if not isinstance(self.max_bytes, int) or self.max_bytes < 512:
            raise AdvisoryError(
                "the advisory context must be bounded to at least 512 bytes")
        payload = self.payload()
        size = len(_canonical(payload).encode("utf-8"))
        if size > self.max_bytes:
            raise AdvisoryError(
                "the advisory context is %d bytes, over the %d-byte bound"
                % (size, self.max_bytes))

    def payload(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "evidence": [dict(item) for item in self.evidence],
            "hypotheses": [dict(item) for item in self.hypotheses],
            "omitted_evidence": self.omitted_evidence,
        }

    def prompt(self) -> str:
        return ("ADVISORY_CONTEXT " + _canonical(self.payload()))

    def prompt_digest(self) -> str:
        return "prompt-" + _digest({
            "system": _SYSTEM_PROMPT, "prompt": self.prompt()})

    def evidence_ids(self) -> frozenset:
        return frozenset(str(item.get("evidence_id", ""))
                         for item in self.evidence)

    def evidence_by_id(self) -> Dict[str, Mapping[str, Any]]:
        return {str(item.get("evidence_id", "")): item
                for item in self.evidence}


def build_advisory_context(
        *, program_id: str,
        evidence_index: Mapping[str, Mapping[str, Any]],
        records: Sequence[HypothesisRecord] = (),
        max_items: int = 16,
        max_bytes: int = 8192) -> AdvisoryContext:
    """Project an evidence index onto the bounded advisory facts.

    Nothing here reads a body, a header value, a query value or a credential.
    A model-inference record is not evidence and is not offered as such; it is
    counted as omitted.
    """
    if not isinstance(evidence_index, Mapping):
        raise AdvisoryError("the evidence index must be a mapping")
    if not isinstance(max_items, int) or max_items < 1:
        raise AdvisoryError("max_items must be a positive integer")
    projected: list = []
    ordered = sorted(evidence_index.items(), key=lambda item: str(item[0]))
    for evidence_id, entry in ordered:
        if not isinstance(entry, Mapping):
            continue
        authority = str(entry.get("authority", "") or "").strip().lower()
        if authority in ("model_inference", "textual_similarity",
                         "shared_family_label"):
            # Not evidence: never offered to the model as a fact.
            continue
        item = {
            "evidence_id": _safe(evidence_id, "evidence_id", max_len=128),
            "authority": authority or "unknown",
            "status": str(entry.get("status", "") or "unknown").strip().lower(),
            "normalized_delta": bool(entry.get("normalized_delta")),
        }
        capability = str(entry.get("capability_id", "") or "").strip()
        if capability:
            item["capability_id"] = _safe(
                capability, "capability_id", max_len=128)
        classification = entry.get("semantic_classification")
        if isinstance(classification, Mapping):
            value = str(classification.get("classification", "") or "").strip()
            if value:
                item["semantic_class"] = _safe(
                    value, "semantic_class", max_len=64)
        projected.append(item)
    omitted = max(0, len(projected) - max_items)
    evidence = tuple(projected[:max_items])
    hypotheses = []
    for record in records[:max_items]:
        hypotheses.append({
            "hypothesis_id": record.hypothesis_id,
            "claim": record.claim,
            "family": record.family,
            "status": record.status.value,
        })
    return AdvisoryContext(
        program_id=program_id, evidence=evidence,
        hypotheses=tuple(hypotheses), omitted_evidence=omitted,
        max_bytes=max_bytes)


@dataclass(frozen=True)
class AdvisorySuggestion:
    """One model suggestion.  Authority is fixed; there is no status field."""

    suggestion_id: str
    claim: str
    family: str
    cited_evidence_ids: Tuple[str, ...]
    alternative_explanations: Tuple[str, ...]
    falsification_conditions: Tuple[str, ...]
    provider: str
    model: str
    prompt_digest: str
    authority: str = "model_advisory"
    schema_version: str = ADVISORY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != ADVISORY_SCHEMA_VERSION:
            raise AdvisoryError("advisory suggestion schema mismatch")
        if self.authority != "model_advisory":
            raise AdvisoryError(
                "a model suggestion's authority is fixed model_advisory")
        object.__setattr__(self, "claim",
                           _safe(self.claim, "suggestion claim"))
        try:
            family = HypothesisFamily(self.family)
        except ValueError:
            raise AdvisoryError(
                "unsupported suggestion family: " + str(self.family))
        object.__setattr__(self, "family", family.value)
        cited = tuple(str(item) for item in self.cited_evidence_ids
                      if str(item).strip())
        if not cited:
            raise AdvisoryError("a suggestion must cite the evidence it read")
        object.__setattr__(self, "cited_evidence_ids", cited)
        alternatives = tuple(
            _safe(item, "alternative_explanation", max_len=280)
            for item in self.alternative_explanations)
        if not alternatives:
            raise AdvisoryError(
                "a suggestion must state the alternative explanations")
        falsifications = tuple(
            _safe(item, "falsification_condition", max_len=280)
            for item in self.falsification_conditions)
        if not falsifications:
            raise AdvisoryError(
                "a suggestion must state what would falsify it")
        object.__setattr__(self, "alternative_explanations", alternatives)
        object.__setattr__(self, "falsification_conditions", falsifications)
        object.__setattr__(self, "provider", _safe(
            self.provider, "provider", max_len=64))
        object.__setattr__(self, "model", _safe(
            self.model, "model", max_len=128))
        object.__setattr__(self, "prompt_digest", _safe(
            self.prompt_digest, "prompt_digest", max_len=128))
        object.__setattr__(self, "suggestion_id", _safe(
            self.suggestion_id, "suggestion_id", max_len=128))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "suggestion_id": self.suggestion_id,
            "claim": self.claim,
            "family": self.family,
            "cited_evidence_ids": list(self.cited_evidence_ids),
            "alternative_explanations": list(self.alternative_explanations),
            "falsification_conditions": list(self.falsification_conditions),
            "provider": self.provider,
            "model": self.model,
            "prompt_digest": self.prompt_digest,
            "authority": self.authority,
        }


@dataclass(frozen=True)
class AdvisoryBatch:
    """The suggestions one bounded call produced, and what it refused."""

    context_digest: str
    provider: str
    model: str
    suggestions: Tuple[AdvisorySuggestion, ...]
    rejected: Tuple[Mapping[str, str], ...] = ()
    omitted_suggestions: int = 0
    schema_version: str = ADVISORY_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "context_digest": self.context_digest,
            "provider": self.provider,
            "model": self.model,
            "suggestions": [item.to_dict() for item in self.suggestions],
            "rejected": [dict(item) for item in self.rejected],
            "omitted_suggestions": self.omitted_suggestions,
        }


class AdvisoryProvider(Protocol):
    """A caller-supplied model adapter.  It returns text, never authority."""

    name: str
    model: str

    def complete(self, system: str, prompt: str) -> Any:
        ...


class DeterministicAdvisoryProvider:
    """The offline default: fixed rules over the bounded context.

    It produces the same suggestions for the same context, needs no network,
    and is the provider every test uses.
    """

    name = "deterministic-offline"
    model = "rules-v1"

    def complete(self, system: str, prompt: str) -> Any:
        prefix = "ADVISORY_CONTEXT "
        if not prompt.startswith(prefix):
            return _Reply(False, "", "the prompt carries no advisory context")
        try:
            context = json.loads(prompt[len(prefix):])
        except ValueError:
            return _Reply(False, "", "the advisory context is not valid JSON")
        suggestions = []
        for item in context.get("evidence") or ():
            if not isinstance(item, Mapping):
                continue
            if not item.get("normalized_delta"):
                continue
            authority = str(item.get("authority", ""))
            if authority not in ("retained_observation", "verified_live",
                                 "trusted_test_fixture"):
                continue
            capability = str(item.get("capability_id", ""))
            family = ("authorization" if "principal" in capability
                      else "other")
            suggestions.append({
                "claim": ("The normalized difference observed under capability "
                          "%s may indicate a %s weakness; it is a question, "
                          "not a finding" % (capability or "unknown", family)),
                "family": family,
                "cited_evidence_ids": [item["evidence_id"]],
                "alternative_explanations": [
                    "per-principal personalization that the contract does "
                    "not prohibit",
                    "a temporal or state drift between the two requests",
                    "an artefact the normalizer did not remove",
                ],
                "falsification_conditions": [
                    "a same-principal negative control also differs",
                    "a second-context reproduction returns normalized-"
                    "identical responses",
                ],
            })
        return _Reply(True, json.dumps({"suggestions": suggestions}))


class _Reply:
    """The minimal reply shape an adapter returns."""

    def __init__(self, success: bool, content: str, error: str = ""):
        self.success = bool(success)
        self.content = str(content)
        self.error = str(error)


def _parse_suggestions(raw: Any, *, context: AdvisoryContext,
                       provider: AdvisoryProvider,
                       max_suggestions: int) -> Tuple[
                           Tuple[AdvisorySuggestion, ...],
                           Tuple[Mapping[str, str], ...], int]:
    suggestions: list = []
    rejected: list = []
    if not isinstance(raw, Mapping):
        raise AdvisoryError("a model reply is a JSON object")
    items = raw.get("suggestions")
    if not isinstance(items, list):
        raise AdvisoryError("a model reply carries a suggestions list")
    valid_ids = context.evidence_ids()
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            rejected.append({"index": str(index),
                             "reason": "a suggestion is a JSON object"})
            continue
        forbidden = sorted(set(item) & FORBIDDEN_ADVISORY_KEYS)
        if forbidden:
            rejected.append({
                "index": str(index),
                "reason": ("a model suggestion may not assert %s"
                           % ", ".join(forbidden))})
            continue
        if len(suggestions) >= max_suggestions:
            continue
        try:
            cited = tuple(str(evidence_id)
                          for evidence_id in item.get("cited_evidence_ids")
                          or ())
            unknown = [evidence_id for evidence_id in cited
                       if evidence_id not in valid_ids]
            if unknown:
                raise AdvisoryError(
                    "a suggestion cites evidence outside the bounded context: "
                    + ", ".join(unknown))
            claim = str(item.get("claim", ""))
            family = str(item.get("family", ""))
            alternatives = tuple(item.get("alternative_explanations") or ())
            falsifications = tuple(
                item.get("falsification_conditions") or ())
            suggestion = AdvisorySuggestion(
                suggestion_id="adv-" + _digest({
                    "claim": claim, "family": family, "cited": list(cited),
                    "prompt": context.prompt_digest()}),
                claim=claim, family=family, cited_evidence_ids=cited,
                alternative_explanations=alternatives,
                falsification_conditions=falsifications,
                provider=provider.name, model=provider.model,
                prompt_digest=context.prompt_digest())
        except AdvisoryError as error:
            rejected.append({"index": str(index), "reason": str(error)})
            continue
        suggestions.append(suggestion)
    omitted = max(0, len(items) - len(suggestions) - len(rejected))
    return tuple(suggestions), tuple(rejected), omitted


def advise(*, context: AdvisoryContext,
           provider: Optional[AdvisoryProvider] = None,
           max_suggestions: int = 8) -> AdvisoryBatch:
    """Ask a provider for bounded suggestions; never for a verdict."""
    if not isinstance(context, AdvisoryContext):
        raise AdvisoryError("advise takes an AdvisoryContext")
    if not isinstance(max_suggestions, int) or max_suggestions < 1:
        raise AdvisoryError("max_suggestions must be a positive integer")
    provider = provider or DeterministicAdvisoryProvider()
    name = str(getattr(provider, "name", "") or "unnamed")
    model = str(getattr(provider, "model", "") or "unknown")
    try:
        reply = provider.complete(_SYSTEM_PROMPT, context.prompt())
    except Exception as error:  # noqa: BLE001 - a provider failure is data
        return AdvisoryBatch(
            context_digest=context.prompt_digest(), provider=name,
            model=model, suggestions=(),
            rejected=({"index": "-1",
                       "reason": "the advisory provider failed: %s" % error},))
    if not getattr(reply, "success", False):
        return AdvisoryBatch(
            context_digest=context.prompt_digest(), provider=name,
            model=model, suggestions=(),
            rejected=({"index": "-1",
                       "reason": "the advisory provider returned no reply: %s"
                                 % str(getattr(reply, "error", ""))},))
    try:
        payload = json.loads(str(getattr(reply, "content", "")))
    except ValueError:
        return AdvisoryBatch(
            context_digest=context.prompt_digest(), provider=name,
            model=model, suggestions=(),
            rejected=({"index": "-1",
                       "reason": "the advisory reply is not valid JSON"},))
    suggestions, rejected, omitted = _parse_suggestions(
        payload, context=context, provider=provider,
        max_suggestions=max_suggestions)
    return AdvisoryBatch(
        context_digest=context.prompt_digest(), provider=name, model=model,
        suggestions=suggestions, rejected=rejected,
        omitted_suggestions=omitted)


def adopt_suggestion(suggestion: AdvisorySuggestion, *,
                     ledger: HypothesisLedger,
                     context: AdvisoryContext) -> HypothesisRecord:
    """Turn a suggestion into a hypothesis -- and nothing more.

    The record has no supporting evidence and no outcome history, so its
    derived status is ``hypothesis``.  The cited evidence must already exist in
    the bounded context, and all citations must agree on one capability: a
    suggestion cannot smuggle in a resource the campaign never observed.
    """
    if not isinstance(suggestion, AdvisorySuggestion):
        raise AdvisoryError("adopt_suggestion takes an AdvisorySuggestion")
    if not isinstance(ledger, HypothesisLedger):
        raise AdvisoryError("adopt_suggestion takes a HypothesisLedger")
    if not isinstance(context, AdvisoryContext):
        raise AdvisoryError("adopt_suggestion takes the AdvisoryContext")
    valid = context.evidence_ids()
    unknown = [evidence_id for evidence_id
               in suggestion.cited_evidence_ids if evidence_id not in valid]
    if unknown:
        raise AdvisoryError(
            "the suggestion cites evidence outside the bounded context: "
            + ", ".join(unknown))
    by_id = context.evidence_by_id()
    capabilities = sorted({str(by_id[evidence_id].get("capability_id", ""))
                           for evidence_id in suggestion.cited_evidence_ids
                           if str(by_id[evidence_id].get("capability_id", ""))})
    if len(capabilities) != 1:
        raise AdvisoryError(
            "an adopted suggestion must cite evidence from exactly one "
            "capability; got %d" % len(capabilities))
    record = HypothesisRecord(
        hypothesis_id="",
        program_id=context.program_id,
        claim=suggestion.claim,
        family=suggestion.family,
        capability_id=capabilities[0],
        supporting_evidence=(),
        contradicting_evidence=(),
        attestation_ids=(),
        preconditions=(
            Precondition(
                name="operator_authorization",
                satisfied=None,
                detail=("a model suggestion carries no authority; the "
                        "operator must authorize any experiment")),
        ),
        missing_test_state=(
            "the suggestion cites no test-state evidence; readiness must be "
            "evaluated before execution",
        ),
        alternative_explanations=suggestion.alternative_explanations,
        falsification_conditions=suggestion.falsification_conditions,
        information_gain=1,
        request_cost=1,
        authorization_requirements=("operator_authorization",),
    )
    return ledger.add(record)
