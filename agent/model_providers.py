"""Model providers: one interface, local-first, offline-always-usable.

The project already has a hardened gateway for its NVIDIA-hosted roles
(:mod:`agent.model_gateway`).  The research runtime needs the same properties
for a *broader* provider surface: a local Ollama model where one is installed,
an explicit offline fallback when no model exists, and — only when the
operator configures one — a remote provider.

What every provider in this module guarantees:

* **No fabricated answer.**  When no model is usable, ``complete`` returns an
  unsuccessful reply whose error says so; it never returns invented content.
* **Bounded work.**  Timeouts, response-size ceilings and a per-call
  inference budget are enforced by the caller (:mod:`agent.research_campaign`),
  so a slow or chatty model cannot exhaust a run.
* **No secrets in this module.**  Providers read their configuration from
  settings; no key is hard-coded, and none is ever logged or returned in a
  reply.
* **Untrusted output.**  A reply is raw text until it passes the role's schema
  validation and the fact checks in :mod:`agent.research_pipeline`.

The operator's hardware is constrained (a 4 GB laptop GPU, ~8 GB RAM), so this
interface is designed for small local models used one role at a time.  Nothing
here requires a purchased service for the platform to run.
"""

from __future__ import annotations

import dataclasses
import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

PROVIDER_SCHEMA_VERSION = "bbh-model-provider-v1"

#: The local Ollama endpoint, overridable in settings.  Loopback only.
OLLAMA_DEFAULT_URL = "http://127.0.0.1:11434"
#: A response larger than this is truncated and marked as such: a model that
#: returns a book has not answered the question.
MAX_RESPONSE_BYTES = 256 * 1024
#: The per-call default timeout.  A constrained laptop must not hang a role.
DEFAULT_TIMEOUT_SECONDS = 60.0


class ProviderUnavailable(RuntimeError):
    """The provider cannot be used right now."""


@dataclasses.dataclass(frozen=True)
class ModelReply:
    """One model response, with everything the caller needs to judge it."""

    content: str
    provider: str
    model: str
    success: bool
    error: str = ""
    latency_seconds: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    truncated: bool = False
    raw_bytes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": PROVIDER_SCHEMA_VERSION,
            "provider": self.provider,
            "model": self.model,
            "success": self.success,
            "error": self.error,
            "latency_seconds": round(self.latency_seconds, 3),
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "truncated": self.truncated,
            "raw_bytes": self.raw_bytes,
            # The content is the caller's to judge; it is never treated as
            # permission, evidence or a policy decision by this module.
            "content": self.content,
        }


class ModelProvider:
    """The interface every provider implements."""

    name = "unset"
    remote = False

    def describe(self) -> Dict[str, Any]:
        """What this provider is, for the operator surface.  No secrets."""
        return {
            "provider": self.name,
            "remote": self.remote,
            "available": self.available(),
            "detail": self.detail(),
        }

    def available(self) -> bool:
        raise NotImplementedError

    def detail(self) -> str:
        return ""

    def complete(self, system: str, prompt: str, *,
                 max_tokens: int = 512,
                 timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
                 ) -> ModelReply:
        raise NotImplementedError


class OllamaProvider(ModelProvider):
    """A local Ollama model, detected rather than assumed.

    The model name is configuration, never a promise: ``available`` asks the
    local runtime which models it actually has, and a configured model that
    is not installed reads as unavailable rather than as a fallback to some
    other model.
    """

    name = "ollama_local"
    remote = False

    def __init__(self, model: str = "qwen2.5:3b-instruct",
                 base_url: str = OLLAMA_DEFAULT_URL,
                 timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
                 ) -> None:
        self.model = model
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._installed: Optional[Tuple[str, ...]] = None

    def detail(self) -> str:
        return ("local Ollama at %s, model %s (detected: %s)"
                % (self._base_url, self.model,
                   "installed" if self._is_installed() else
                   "not installed or the runtime is unreachable"))

    def _tags(self) -> Tuple[str, ...]:
        """The locally installed model names, or an empty tuple."""
        if self._installed is not None:
            return self._installed
        try:
            with urllib.request.urlopen("%s/api/tags" % self._base_url,
                                        timeout=5) as response:
                payload = json.loads(response.read(MAX_RESPONSE_BYTES)
                                     .decode("utf-8", "replace"))
            names = tuple(str(m.get("name", "")) for m in
                          payload.get("models") or ())
        except (urllib.error.URLError, OSError, ValueError):
            names = ()
        self._installed = names
        return names

    def _is_installed(self) -> bool:
        return any(name == self.model or name.startswith(self.model + ":")
                   for name in self._tags())

    def available(self) -> bool:
        return bool(self._tags()) and self._is_installed()

    def complete(self, system: str, prompt: str, *,
                 max_tokens: int = 512,
                 timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
                 ) -> ModelReply:
        if not self._is_installed():
            return ModelReply(content="", provider=self.name,
                              model=self.model, success=False,
                              error=("the local model %s is not installed; "
                                     "installed: %s"
                                     % (self.model, ", ".join(self._tags())
                                        or "(none)")))
        body = json.dumps({
            "model": self.model,
            "system": system,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"num_predict": max_tokens, "temperature": 0},
        }).encode("utf-8")
        request = urllib.request.Request(
            "%s/api/generate" % self._base_url, data=body, method="POST",
            headers={"Content-Type": "application/json"})
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as r:
                raw = r.read(MAX_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, OSError) as exc:
            return ModelReply(content="", provider=self.name,
                              model=self.model, success=False,
                              error="the local model call failed: %s" % exc,
                              latency_seconds=time.monotonic() - started)
        truncated = len(raw) > MAX_RESPONSE_BYTES
        latency = time.monotonic() - started
        try:
            payload = json.loads(raw[:MAX_RESPONSE_BYTES].decode("utf-8",
                                                                 "replace"))
        except ValueError as exc:
            return ModelReply(content="", provider=self.name,
                              model=self.model, success=False,
                              error="the local model returned unparseable "
                                    "output: %s" % exc,
                              latency_seconds=latency, raw_bytes=len(raw),
                              truncated=truncated)
        return ModelReply(
            content=str(payload.get("response", "")),
            provider=self.name, model=self.model, success=True,
            latency_seconds=latency,
            prompt_tokens=int(payload.get("prompt_eval_count") or 0),
            completion_tokens=int(payload.get("eval_count") or 0),
            truncated=truncated, raw_bytes=len(raw))


class NoModelProvider(ModelProvider):
    """The explicit offline fallback: it never pretends to reason.

    The research runtime is complete without a model — every role produces
    its deterministic analysis — so this provider exists to make the
    *absence* of a model visible in the operator surface rather than
    substituting silence for reasoning or, worse, fabricated success.
    """

    name = "none"
    remote = False

    def __init__(self, reason: str = "no model provider is configured") -> None:
        self._reason = reason

    def available(self) -> bool:
        return False

    def detail(self) -> str:
        return self._reason

    def complete(self, system: str, prompt: str, *,
                 max_tokens: int = 512,
                 timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
                 ) -> ModelReply:
        return ModelReply(content="", provider=self.name, model="",
                          success=False, error=self._reason)


class FakeProvider(ModelProvider):
    """A deterministic provider for tests: no model, no network."""

    name = "fake"
    remote = False

    def __init__(self, replies: Optional[Mapping[str, str]] = None,
                 model: str = "fake-model") -> None:
        self._replies = dict(replies or {})
        self._model = model
        self.calls: List[Dict[str, Any]] = []

    def available(self) -> bool:
        return True

    def detail(self) -> str:
        return "the deterministic fake provider used by tests"

    def complete(self, system: str, prompt: str, *,
                 max_tokens: int = 512,
                 timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
                 ) -> ModelReply:
        self.calls.append({"system": system, "prompt": prompt,
                           "max_tokens": max_tokens})
        for key, content in self._replies.items():
            if key in prompt:
                return ModelReply(content=content, provider=self.name,
                                  model=self._model, success=True,
                                  latency_seconds=0.0)
        return ModelReply(content="", provider=self.name, model=self._model,
                          success=False,
                          error="the fake provider has no reply for this "
                                "prompt")


class ProviderRegistry:
    """The configured providers, and the one selected for a run.

    Selection is deterministic and honest: the first *available* provider in
    the configured order wins, and when none is available the registry
    selects the explicit no-model provider so the operator surface can say
    exactly that.
    """

    def __init__(self, providers: Optional[Sequence[ModelProvider]] = None,
                 settings: Optional[Mapping[str, Any]] = None) -> None:
        self._settings = settings or {}
        research = self._settings.get("research") or {}
        if providers is None:
            providers = _providers_from_settings(self._settings)
        self._providers: List[ModelProvider] = list(providers)
        self._configured_model = str(research.get("model")
                                     or "qwen2.5:3b-instruct")

    def describe(self) -> List[Dict[str, Any]]:
        return [provider.describe() for provider in self._providers]

    def selected(self) -> ModelProvider:
        for provider in self._providers:
            if provider.available():
                return provider
        return NoModelProvider(
            "no configured model provider is available; the research runtime "
            "runs in no-model mode (%s)" % self._configured_model)


def _providers_from_settings(settings: Mapping[str, Any]
                             ) -> List[ModelProvider]:
    research = settings.get("research") or {}
    providers: List[ModelProvider] = []
    if research.get("local_enabled", True):
        providers.append(OllamaProvider(
            model=str(research.get("model") or "qwen2.5:3b-instruct"),
            base_url=str(research.get("ollama_url") or OLLAMA_DEFAULT_URL)))
    providers.append(NoModelProvider())
    return providers
