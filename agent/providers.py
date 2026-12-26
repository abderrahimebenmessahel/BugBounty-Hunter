from __future__ import annotations

import json
from typing import Any, Mapping

import requests

from .base import ProviderBase, ProviderResponse
from .analyst import AnalysisResult
from .secret_redaction import redact_secrets

#: How much of a provider's error body may reach a log, a journal or an
#: operator's screen.  A provider error can quote a request in full, so the
#: body is bounded and secret-shaped tokens are masked before it is stored.
_MAX_ERROR_BODY = 240


def _safe_error_body(response: Any) -> str:
    """A bounded, redacted rendering of a provider's error body."""
    try:
        body = str(getattr(response, "text", "") or "")
    except Exception:  # noqa: BLE001 - a body that cannot be read is empty
        body = ""
    body = redact_secrets(body)[:_MAX_ERROR_BODY]
    return body


class StubProvider(ProviderBase):
    """No-op provider for testing and V1 foundation work.

    Returns canned responses without contacting any API.
    """

    def complete(
        self,
        prompt: str,
        system: str = "",
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ) -> ProviderResponse:
        return ProviderResponse(
            content="[stub] no API calls in V1",
            model=self.model,
            provider=self.name,
        )


class MockAnalysisProvider(ProviderBase):
    """Deterministic mock provider for testing.

    Returns a fixed AnalysisResult as a JSON string, suitable for testing
    the LLMAnalyst without making any external calls.
    """

    def __init__(
        self,
        name: str = "mock",
        model: str = "mock-analyst-v1",
        api_key_env: str = "MOCK_API_KEY",
        program_id: str = "mock-program",
        **kwargs: Any,
    ) -> None:
        super().__init__(name, model, api_key_env, **kwargs)
        # Fixed mock response as a JSON string
        self._mock_response = json.dumps(
            {
                "program_id": program_id,
                "facts": f"Explicit facts: program ID {program_id}, active, has bounty.",
                "observations": "The program shows moderate opportunity due to defined scope and bounty.",
                "information_gaps": "Missing detailed asset list and reward structure.",
                "restrictions": "Restrictions present: No automated testing.",
                "areas_of_interest": "Scope assets and reward details need further investigation.",
                "confidence": 0.75,
                "evidence": [f"program_id={program_id}", "status=ACTIVE", "has_bounty=True"],
                "analyst_type": "mock",
                "model": "mock-analyst-v1",
            }
        )

    def complete(
        self,
        prompt: str,
        system: str = "",
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ) -> ProviderResponse:
        # Ignore prompt, system, temperature, max_tokens and return the fixed mock response
        return ProviderResponse(
            content=self._mock_response,
            model=self.model,
            provider=self.name,
        )


class _OpenAICompatibleProvider(ProviderBase):
    """One structured implementation for every OpenAI-compatible endpoint.

    Both NVIDIA routes this project uses (NVIDIA's own catalog and the
    OpenRouter route) speak the OpenAI chat-completions dialect, so the
    transport lives here once: the base URL and model come from
    configuration, the payload carries tools and a JSON schema where a
    provider supports them, and every error is bounded and secret-redacted
    before it can reach a log, a journal or an operator's screen.

    The error vocabulary is deliberately stable -- the tests that pin this
    provider read it, and an operator who learns "HTTP 401: …" once should
    not have to relearn it per provider.
    """

    DEFAULT_BASE_URL = ""
    DEFAULT_MODEL = ""

    def __init__(self, name: str, model: str, api_key_env: str,
                 base_url: str = "", **kwargs: Any) -> None:
        super().__init__(name, model, api_key_env, **kwargs)
        self.base_url = str(base_url or self.DEFAULT_BASE_URL)

    # -- the structured protocol the model gateway speaks -----------------

    def complete_payload(self, payload: Mapping[str, Any]) -> ProviderResponse:
        if not self.api_key:
            return self._failure("API key not found")
        messages = [dict(m) for m in (payload.get("messages") or [])]
        if not messages:
            return self._failure("a payload must carry messages")
        body: dict[str, Any] = {
            "model": str(payload.get("model") or self.model),
            "messages": messages,
            "temperature": float(payload.get("temperature", 0.2)),
            "max_tokens": int(payload.get("max_tokens", 4096)),
        }
        tools = list(payload.get("tools") or [])
        if tools:
            body["tools"] = tools
        response_format = payload.get("response_format")
        if response_format:
            # Guided JSON where the provider supports it.  A provider that
            # ignores it still gets its reply schema-validated by the caller,
            # so this degrades to post-validation rather than to a failure.
            body["response_format"] = dict(response_format)
        try:
            response = requests.post(
                self.base_url,
                headers={"Authorization": "Bearer %s" % self.api_key,
                         "Content-Type": "application/json"},
                json=body,
                timeout=self.timeout,
            )
        except requests.exceptions.RequestException as exc:
            return self._failure("Request failed: %s" % exc)
        if response.status_code != 200:
            return self._failure("HTTP %s: %s" % (response.status_code,
                                                  _safe_error_body(response)))
        try:
            response_json = response.json()
        except json.JSONDecodeError as exc:
            return self._failure("Invalid JSON response: %s" % exc)
        try:
            content = response_json["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            return self._failure("Unexpected response format: %s" % exc)
        usage = response_json.get("usage") or {}
        if not isinstance(usage, Mapping):
            usage = {}
        return ProviderResponse(content=str(content), model=self.model,
                                provider=self.name, usage=dict(usage),
                                success=True)

    # -- the legacy protocol, adapted onto the structured one ------------

    def complete(self, prompt: str, system: str = "",
                 temperature: float = 0.2,
                 max_tokens: int = 4096) -> ProviderResponse:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        return self.complete_payload({
            "model": self.model, "messages": messages,
            "temperature": temperature, "max_tokens": max_tokens})

    def _failure(self, detail: str) -> ProviderResponse:
        return ProviderResponse(content="", model=self.model,
                                provider=self.name, success=False,
                                error=redact_secrets(detail))


class NemotronProvider(_OpenAICompatibleProvider):
    """Nemotron via the OpenRouter route.

    The shipped default model id is retained for compatibility; the
    catalog-verified id comes from configuration, because an id this class
    defaults to must never be assumed to still exist.
    """

    DEFAULT_BASE_URL = "https://openrouter.ai/api/v1/chat/completions"
    DEFAULT_MODEL = "nvidia/nemotron-3-super-120b-a12b:free"

    def __init__(self, name: str = "nemotron",
                 model: str = "nvidia/nemotron-3-super-120b-a12b:free",
                 api_key_env: str = "OPENROUTER_API_KEY",
                 base_url: str = "", **kwargs: Any) -> None:
        super().__init__(name, model, api_key_env, base_url, **kwargs)


class NvidiaBuildProvider(_OpenAICompatibleProvider):
    """Nemotron via NVIDIA's own catalog endpoint (integrate.api.nvidia.com).

    This is the project's primary NVIDIA route: the endpoint already coded
    here is the one the operator's ``NVIDIA_BUILD_API_KEY`` is entitled to,
    and it is where model availability and terms are verified before any
    model is configured.
    """

    DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1/chat/completions"
    DEFAULT_MODEL = "nvidia/nemotron-3-ultra-550b-a55b"

    def __init__(self, name: str = "nvidia-build",
                 model: str = "nvidia/nemotron-3-ultra-550b-a55b",
                 api_key_env: str = "NVIDIA_BUILD_API_KEY",
                 base_url: str = "", **kwargs: Any) -> None:
        super().__init__(name, model, api_key_env, base_url, **kwargs)


def validate_provider_contract() -> tuple:
    """Self-check: the provider contracts hold in this interpreter.

    This check is deliberately transport-free.  Constructing a provider whose
    key is present and calling it would issue a real request to a hosted
    endpoint -- which is the operator's entitlement to spend, never a
    self-check's -- so the contract is verified without a call: an https
    default, and a payload that fails closed before any transport when it
    carries no messages.  Behavioural checks live in the provider tests,
    which patch the transport.
    """
    violations: list = []
    for provider_class in (NemotronProvider, NvidiaBuildProvider):
        provider = provider_class()
        if not provider.base_url.startswith("https://"):
            violations.append("%s does not default to an https endpoint"
                              % provider_class.__name__)
        reply = provider.complete_payload({"messages": []})
        if reply.success:
            violations.append("%s accepted an empty payload"
                              % provider_class.__name__)
        if not reply.error:
            violations.append("%s failed without a reason the operator could "
                              "read" % provider_class.__name__)
    return tuple(violations)
