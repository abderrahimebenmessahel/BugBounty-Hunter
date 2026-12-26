"""Tests for the AI analyst abstraction.

All data is synthetic/local. No network access, no LLM calls.
"""

import json
import pytest

from tests.mock_data import make_basic_program, make_minimal_program
from models.program import ProgramStatus
from agent.analyst import Analyst, StubAnalyst, AnalysisResult, LLMAnalyst
from agent.providers import MockAnalysisProvider
from agent.base import ProviderBase, ProviderResponse


def test_analyst_is_abstract():
    # Cannot instantiate abstract base class directly
    with pytest.raises(TypeError):
        Analyst()  # type: ignore


def test_stub_analyst_can_be_instantiated():
    analyst = StubAnalyst()
    assert analyst.analyst_type == "stub"
    assert analyst.model == "stub-analyst-v1"


def test_stub_analyst_returns_analysis_result():
    analyst = StubAnalyst()
    program = make_basic_program()
    result = analyst.analyze(program)
    assert isinstance(result, AnalysisResult)
    assert result.program_id == "test-1"
    # Check that the new fields are present and have expected types
    assert isinstance(result.facts, str)
    assert isinstance(result.observations, str)
    assert isinstance(result.information_gaps, str)
    assert isinstance(result.restrictions, str)
    assert isinstance(result.areas_of_interest, str)
    assert isinstance(result.confidence, float)
    assert isinstance(result.evidence, list)
    assert isinstance(result.analyst_type, str)
    assert isinstance(result.model, str)


def test_stub_output_is_deterministic():
    analyst = StubAnalyst()
    program = make_basic_program("det-1")
    result1 = analyst.analyze(program)
    result2 = analyst.analyze(program)
    assert result1 == result2


def test_stub_confidence_in_bounds():
    analyst = StubAnalyst()
    program = make_basic_program()
    result = analyst.analyze(program)
    assert 0.0 <= result.confidence <= 1.0


def test_stub_identifies_itself():
    analyst = StubAnalyst(name="my-stub", model_name="test-model")
    program = make_basic_program()
    result = analyst.analyze(program)
    assert result.analyst_type == "my-stub"
    assert result.model == "test-model"


def test_stub_handles_minimal_program():
        # Program with only required fields (name is required)
        program = make_minimal_program("minimal")
        analyst = StubAnalyst()
        result = analyst.analyze(program)
        assert result.program_id == "minimal"
        # Should still produce an AnalysisResult with some observations
        assert isinstance(result.facts, str)
        assert isinstance(result.observations, str)
        assert isinstance(result.information_gaps, str)
        assert isinstance(result.restrictions, str)
        assert isinstance(result.areas_of_interest, str)
        assert 0.0 <= result.confidence <= 1.0


def test_stub_preserves_program_id():
    analyst = StubAnalyst()
    pid = "uuid-123456"
    program = make_basic_program(pid)  # make_basic_program takes program_id as first arg
    result = analyst.analyze(program)
    assert result.program_id == pid


def test_stub_result_is_serializable():
    analyst = StubAnalyst()
    program = make_basic_program()
    result = analyst.analyze(program)
    # Convert to dict via dataclasses.asdict
    data = {
        "program_id": result.program_id,
        "facts": result.facts,
        "observations": result.observations,
        "information_gaps": result.information_gaps,
        "restrictions": result.restrictions,
        "areas_of_interest": result.areas_of_interest,
        "confidence": result.confidence,
        "evidence": result.evidence,
        "analyst_type": result.analyst_type,
        "model": result.model,
    }
    # Should be able to dump to JSON without error
    json_str = json.dumps(data)
    # And load back
    loaded = json.loads(json_str)
    assert loaded["program_id"] == "test-1"
    assert loaded["analyst_type"] == "stub"
    assert loaded["model"] == "stub-analyst-v1"


class TestLLMAnalyst:
    def test_llm_analyst_can_be_instantiated(self):
        provider = MockAnalysisProvider()
        analyst = LLMAnalyst(provider=provider)
        assert analyst.provider == provider
        assert analyst.analyst_type == "llm"
        assert analyst.model == provider.model

    def test_llm_analyst_with_custom_types(self):
        provider = MockAnalysisProvider(name="custom", model="custom-model")
        analyst = LLMAnalyst(provider=provider, analyst_type="custom-analyst", model="override-model")
        assert analyst.analyst_type == "custom-analyst"
        assert analyst.model == "override-model"

    def test_llm_analyst_returns_analysis_result(self):
        # Use a provider that returns the correct program_id to pass validation
        class ValidProvider(ProviderBase):
            def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
                return ProviderResponse(
                    content=json.dumps({
                        "program_id": "test-llm",
                        "facts": "Explicit facts: program ID test-llm, active, has bounty.",
                        "observations": "The program shows moderate opportunity due to defined scope and bounty.",
                        "information_gaps": "Missing detailed asset list and reward structure.",
                        "restrictions": "Restrictions present: No automated testing.",
                        "areas_of_interest": "Scope assets and reward details need further investigation.",
                        "confidence": 0.75,
                        "evidence": ["program_id=test-llm", "status=ACTIVE", "has_bounty=True"],
                        "analyst_type": "from-provider",
                        "model": "provider-model",
                    }),
                    model=self.model,
                    provider=self.name,
                    success=True,
                )

        provider = ValidProvider(name="valid", model="valid-model", api_key_env="VALID_KEY")
        analyst = LLMAnalyst(provider=provider)
        program = make_basic_program("test-llm")
        result = analyst.analyze(program)
        assert isinstance(result, AnalysisResult)
        # Check that the result matches the provider's content
        assert result.program_id == "test-llm"
        assert result.facts == "Explicit facts: program ID test-llm, active, has bounty."
        assert result.observations == "The program shows moderate opportunity due to defined scope and bounty."
        assert result.information_gaps == "Missing detailed asset list and reward structure."
        assert result.restrictions == "Restrictions present: No automated testing."
        assert result.areas_of_interest == "Scope assets and reward details need further investigation."
        assert result.confidence == 0.75
        assert result.evidence == ["program_id=test-llm", "status=ACTIVE", "has_bounty=True"]
        assert result.analyst_type == "llm"
        assert result.model == "valid-model"

    def test_llm_analyst_deterministic(self):
        provider = MockAnalysisProvider()
        analyst = LLMAnalyst(provider=provider)
        program = make_basic_program("det-llm")
        result1 = analyst.analyze(program)
        result2 = analyst.analyze(program)
        assert result1 == result2

    def test_llm_analyst_handles_provider_failure(self):
        """Test that provider failure gracefully falls back to StubAnalyst (V6.3 behavior)."""
        class FailingProvider(ProviderBase):
            def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
                return ProviderResponse(
                    content="", model=self.model, provider=self.name,
                    success=False, error="provider failed",
                )

        provider = FailingProvider(name="fail", model="fail-model", api_key_env="FAIL_KEY")
        analyst = LLMAnalyst(provider=provider)
        program = make_basic_program("fail-test")
        # V6.3: Should not raise, should fall back to StubAnalyst
        result = analyst.analyze(program)
        # Verify fallback result
        assert result.analyst_type == "stub"
        assert "fallback" in result.facts.lower() or "program id" in result.facts.lower()

    def test_llm_analyst_handles_invalid_json(self):
        """Test that invalid JSON gracefully falls back to StubAnalyst (V6.3 behavior)."""
        class InvalidJSONProvider(ProviderBase):
            def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
                return ProviderResponse(
                    content="{ not valid json }", model=self.model, provider=self.name,
                    success=True,
                )

        provider = InvalidJSONProvider(name="invalid", model="invalid-model", api_key_env="INVALID_KEY")
        analyst = LLMAnalyst(provider=provider)
        program = make_basic_program("invalid-json-test")
        # V6.3: Should not raise, should fall back to StubAnalyst
        result = analyst.analyze(program)
        # Verify fallback result
        assert result.analyst_type == "stub"
        assert "fallback" in result.facts.lower() or "program id" in result.facts.lower()

    def test_llm_analyst_missing_fields_defaults(self):
        # Provider returns JSON with all required fields; analyst_type and model should be overridden by LLMAnalyst
        class CompleteJSONProvider(ProviderBase):
            def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
                return ProviderResponse(
                    content=json.dumps({
                        "program_id": "partial-test",
                        "facts": "q",
                        "observations": "s",
                        "information_gaps": "i",
                        "restrictions": "r",
                        "areas_of_interest": "a",
                        "confidence": 0.5,
                        "evidence": ["e1"],
                        "analyst_type": "from-provider",  # Will be overridden
                        "model": "provider-model",       # Will be overridden
                    }), model=self.model, provider=self.name,
                    success=True,
                )

        provider = CompleteJSONProvider(name="partial", model="partial-model", api_key_env="PARTIAL_KEY")
        analyst = LLMAnalyst(provider=provider, analyst_type="partial-analyst", model="partial-model-v2")
        program = make_basic_program("partial-test")
        result = analyst.analyze(program)
        assert result.analyst_type == "partial-analyst"
        assert result.model == "partial-model-v2"
        # Other fields should come from the JSON
        assert result.program_id == "partial-test"
        assert result.facts == "q"
        assert result.observations == "s"
        assert result.information_gaps == "i"
        assert result.restrictions == "r"
        assert result.areas_of_interest == "a"
        assert result.confidence == 0.5
        assert result.evidence == ["e1"]