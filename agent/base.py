from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, List, Optional


@dataclass(frozen=True)
class ProviderResponse:
    content: str
    model: str
    provider: str
    usage: dict[str, int] = field(default_factory=dict)
    raw: Any = None
    success: bool = True
    error: str = ""


@dataclass(frozen=True)
class AnalysisResult:
    """Structured output from an AI analyst.

    All fields are intended to be serializable (e.g., to JSON).
    """
    program_id: str
    facts: str
    observations: str
    information_gaps: str
    restrictions: str
    areas_of_interest: str
    confidence: float  # 0.0 to 1.0
    evidence: List[str] = field(default_factory=list)
    analyst_type: str = ""
    model: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0 inclusive")

    def to_dict(self) -> dict:
        """Return a dictionary representation of the analysis result."""
        return {
            "program_id": self.program_id,
            "facts": self.facts,
            "observations": self.observations,
            "information_gaps": self.information_gaps,
            "restrictions": self.restrictions,
            "areas_of_interest": self.areas_of_interest,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "analyst_type": self.analyst_type,
            "model": self.model,
        }

    def to_json(self) -> str:
        """Return JSON representation of the analysis result."""
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "AnalysisResult":
        """Reconstruct an AnalysisResult from its dictionary representation."""
        return cls(**data)

    @classmethod
    def from_json(cls, json_str: str) -> "AnalysisResult":
        """Reconstruct an AnalysisResult from its JSON representation."""
        import json
        return cls.from_dict(json.loads(json_str))


class ProviderBase(ABC):
    """Abstract base for AI providers.

    Concrete implementations supply their own HTTP transport.  This class
    never calls any external API on its own.
    """

    def __init__(self, name: str, model: str, api_key_env: str, **kwargs: Any) -> None:
        self.name = name
        self.model = model
        self.api_key_env = api_key_env
        self.timeout = kwargs.get("timeout_seconds", 120)
        self._api_key: Optional[str] = None

    @property
    def api_key(self) -> Optional[str]:
        if self._api_key is None:
            self._api_key = os.environ.get(self.api_key_env, "")
        return self._api_key or None

    @property
    def is_available(self) -> bool:
        return self.api_key is not None

    @abstractmethod
    def complete(
        self,
        prompt: str,
        system: str = "",
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ) -> ProviderResponse:
        """Send a completion request and return the response.

        Must be implemented by subclasses.  This method must NOT be called
        during V1 foundation work (no external API calls).
        """
        ...

    def complete_payload(self, payload: Mapping[str, Any]) -> ProviderResponse:
        """Send an OpenAI-compatible payload and return the response.

        This is the protocol the model gateway speaks: the payload carries
        ``model``, ``messages``, ``temperature``, ``max_tokens`` and, where a
        provider supports them, ``tools`` and a JSON-schema ``response_format``.
        The default implementation adapts the payload onto ``complete`` so an
        existing provider works with the gateway without being rewritten; a
        provider that supports tools or guided JSON overrides this.
        """
        messages = list(payload.get("messages") or [])
        prompt = next((str(m.get("content", "")) for m in reversed(messages)
                       if m.get("role") == "user"), "")
        system = next((str(m.get("content", "")) for m in messages
                       if m.get("role") == "system"), "")
        return self.complete(
            prompt=prompt,
            system=system,
            temperature=float(payload.get("temperature", 0.2)),
            max_tokens=int(payload.get("max_tokens", 4096)),
        )
