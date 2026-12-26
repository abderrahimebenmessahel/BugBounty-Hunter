from __future__ import annotations

import os
from typing import Any, Optional

from .base import ProviderBase, ProviderResponse
from config.settings import ProviderConfig
from logging_ import get_logger


class ProviderRouter:
    """Routes requests to the highest-priority available provider.

    On provider failure the router can fall back to the next provider in
    priority order, allowing a task to continue from a saved checkpoint.
    """

    def __init__(
        self,
        providers: list[ProviderConfig],
        log_dir: str | None = None,
    ) -> None:
        self._configs = {p.name: p for p in providers}
        self._providers: dict[str, ProviderBase] = {}
        self._logger = get_logger("provider_router", log_dir=log_dir)

    def register(self, name: str, provider: ProviderBase) -> None:
        self._providers[name] = provider

    def _sorted_providers(self) -> list[tuple[int, str, ProviderBase]]:
        """Return providers sorted by priority (lower number = higher priority)."""
        results = []
        for name, provider in self._providers.items():
            cfg = self._configs.get(name)
            if cfg and cfg.enabled and provider.is_available:
                results.append((cfg.priority, name, provider))
        results.sort(key=lambda t: t[0])
        return results

    def available_providers(self) -> list[str]:
        return [name for _, name, _ in self._sorted_providers()]

    def complete(
        self,
        prompt: str,
        system: str = "",
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ) -> ProviderResponse:
        """Try each available provider in priority order until one succeeds."""
        providers = self._sorted_providers()
        if not providers:
            return ProviderResponse(
                content="",
                model="",
                provider="",
                success=False,
                error="No available AI providers",
            )

        last_error = ""
        for _priority, name, provider in providers:
            try:
                self._logger.info(
                    f"Attempting provider {name}",
                    extra={"event": "provider_attempt"},
                )
                response = provider.complete(
                    prompt=prompt,
                    system=system,
                    temperature=temperature,
                    max_tokens=max_tokens,
                )
                if response.success:
                    self._logger.info(
                        f"Provider {name} succeeded",
                        extra={"event": "provider_success"},
                    )
                    return response
                last_error = response.error
                self._logger.warning(
                    f"Provider {name} returned failure: {last_error}",
                    extra={"event": "provider_failure"},
                )
            except Exception as exc:
                last_error = str(exc)
                self._logger.error(
                    f"Provider {name} raised exception: {last_error}",
                    extra={"event": "provider_exception"},
                )

        return ProviderResponse(
            content="",
            model="",
            provider="",
            success=False,
            error=f"All providers failed. Last error: {last_error}",
        )
