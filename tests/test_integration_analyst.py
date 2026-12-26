"""Integration tests for the AI analyst pipeline.

Tests the pipeline: Program -> ProgramRecommender -> Recommendation -> LLMAnalyst -> ProviderBase -> AnalysisResult
"""

import json
import os
from unittest.mock import Mock, patch

import pytest

from models.program import Program, ProgramStatus
from recommendation import ProgramRecommender, Recommendation
from agent.analyst import LLMAnalyst, AnalysisResult
from agent.providers import MockAnalysisProvider, NemotronProvider, ProviderBase, ProviderResponse
from tests.mock_data import make_basic_program, make_program


def test_pipeline_successful_analysis():
    """Test that a valid program flows through the pipeline to produce an AnalysisResult."""
    # 1. Create a program
    program = make_program(
        program_id="test-program",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        min_reward=100.0,
        max_reward=5000.0,
        scope_assets=[],  # We don't need scope for this test
    )

    # 2. Get a recommendation (deterministic core)
    recommender = ProgramRecommender()
    recommendation: Recommendation = recommender.recommend([program])[0]
    assert recommendation.program_id == program.program_id
    # The recommendation should be based on deterministic scoring; we don't need to check the score here

    # 3. Use the original program for analysis (the recommendation doesn't contain the full program)
    # The recommendation is based on the program we passed in, so we can use the same program.

    # 4. Set up a mocked provider that returns a valid AnalysisResult JSON with matching program_id
    class ValidMockProvider(ProviderBase):
        def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
            return ProviderResponse(
                content=json.dumps({
                    "program_id": "test-program",
                    "facts": "Explicit facts: program ID test-program, active, has bounty.",
                    "observations": "The program shows moderate opportunity due to defined scope and bounty.",
                    "information_gaps": "Missing detailed asset list and reward structure.",
                    "restrictions": "Restrictions present: No automated testing.",
                    "areas_of_interest": "Scope assets and reward details need further investigation.",
                    "confidence": 0.75,
                    "evidence": ["program_id=test-program", "status=ACTIVE", "has_bounty=True"],
                    "analyst_type": "from-provider",
                    "model": "provider-model",
                }),
                model=self.model,
                provider=self.name,
                success=True,
            )
    
    mock_provider = ValidMockProvider(name="test-provider", model="test-model", api_key_env="TEST_KEY")

    # 5. Create LLMAnalyst with the mocked provider
    analyst = LLMAnalyst(provider=mock_provider, analyst_type="test-analyst", model="test-model-override")

    # 6. Run the analysis
    result = analyst.analyze(program)

    # 7. Verify the result
    assert isinstance(result, AnalysisResult)
    # Check that the result matches the provider's content (but with overridden analyst_type and model)
    assert result.program_id == "test-program"
    assert result.facts == "Explicit facts: program ID test-program, active, has bounty."
    assert result.observations == "The program shows moderate opportunity due to defined scope and bounty."
    assert result.information_gaps == "Missing detailed asset list and reward structure."
    assert result.restrictions == "Restrictions present: No automated testing."
    assert result.areas_of_interest == "Scope assets and reward details need further investigation."
    assert result.confidence == 0.75
    assert result.evidence == ["program_id=test-program", "status=ACTIVE", "has_bounty=True"]
    # Check that the analyst_type and model are overridden by the LLMAnalyst constructor
    assert result.analyst_type == "test-analyst"
    assert result.model == "test-model-override"

    # 8. Verify that the program was not mutated
    assert program.program_id == "test-program"
    assert program.status == ProgramStatus.ACTIVE
    assert program.reward.has_bounty is True


def test_pipeline_provider_failure():
    """Test that a provider failure is propagated as a RuntimeError."""
    program = make_program(
        program_id="fail-program",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
    )

    # Create a provider that always fails
    class FailingProvider(ProviderBase):
        def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
            return ProviderResponse(
                content="", model=self.model, provider=self.name,
                success=False, error="Provider simulated failure",
            )

    failing_provider = FailingProvider(name="failing", model="fail-model", api_key_env="FAIL_KEY")
    analyst = LLMAnalyst(provider=failing_provider)

    # V6.3: Should not raise, should fall back to StubAnalyst
    result = analyst.analyze(program)
    assert result.analyst_type == "stub"
    assert "fallback" in result.facts.lower() or "program id" in result.facts.lower()


def test_pipeline_invalid_json():
    """Test that an invalid JSON response from the provider falls back to StubAnalyst (V6.3 behavior)."""
    program = make_program(
        program_id="invalid-json-program",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
    )

    class InvalidJSONProvider(ProviderBase):
        def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
            return ProviderResponse(
                content="{ not valid json }", model=self.model, provider=self.name,
                success=True,
            )

    invalid_json_provider = InvalidJSONProvider(name="invalid", model="invalid-model", api_key_env="INVALID_KEY")
    analyst = LLMAnalyst(provider=invalid_json_provider)

    # V6.3: Should not raise, should fall back to StubAnalyst
    result = analyst.analyze(program)
    assert result.analyst_type == "stub"
    assert "fallback" in result.facts.lower() or "program id" in result.facts.lower()


def test_pipeline_with_mocked_nemotron_provider():
    """Test that the pipeline works with a mocked NemotronProvider (to verify compatibility)."""
    program = make_program(
        program_id="nemotron-test-program",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
    )

    # We'll mock the NemotronProvider's complete method to return a fixed JSON string
    with patch("agent.providers.NemotronProvider.complete") as mock_complete:
        mock_complete.return_value = ProviderResponse(
            content=json.dumps({
                "program_id": "nemotron-test-program",
                "facts": "Explicit facts: program ID nemotron-test-program, active, has bounty.",
                "observations": "The program shows high opportunity due to active status and bounty.",
                "information_gaps": "Missing detailed asset list and reward structure.",
                "restrictions": "Restrictions present: None specified.",
                "areas_of_interest": "Scope assets and reward details need further investigation.",
                "confidence": 0.8,
                "evidence": ["program_id=nemotron-test-program", "status=ACTIVE", "has_bounty=True"],
                "analyst_type": "nemotron-analyst",
                "model": "nemotron-model"
            }),
            model="nemotron-model",
            provider="nemotron",
            success=True
        )

        # Create a NemotronProvider (it will try to read the API key from env, but we don't need a real key because we're mocking)
        # We'll set the environment variable to avoid the "API key not found" error
        old_key = os.environ.get("OPENROUTER_API_KEY")
        os.environ["OPENROUTER_API_KEY"] = "test-key-for-mock"
        try:
            provider = NemotronProvider(name="test-nemotron", model="test-nemotron-model")
            analyst = LLMAnalyst(provider=provider, analyst_type="test-analyst", model="test-model-override")
            result = analyst.analyze(program)

            assert result.program_id == "nemotron-test-program"
            assert result.facts == "Explicit facts: program ID nemotron-test-program, active, has bounty."
            assert result.observations == "The program shows high opportunity due to active status and bounty."
            assert result.information_gaps == "Missing detailed asset list and reward structure."
            assert result.restrictions == "Restrictions present: None specified."
            assert result.areas_of_interest == "Scope assets and reward details need further investigation."
            assert result.confidence == 0.8
            assert result.evidence == ["program_id=nemotron-test-program", "status=ACTIVE", "has_bounty=True"]
            # Check that the analyst_type and model are overridden by the LLMAnalyst
            assert result.analyst_type == "test-analyst"
            assert result.model == "test-model-override"
        finally:
            if old_key is not None:
                os.environ["OPENROUTER_API_KEY"] = old_key
            else:
                os.environ.pop("OPENROUTER_API_KEY", None)


def test_pipeline_input_immutability():
    """Test that the input Program object is not mutated by the pipeline."""
    program = make_program(
        program_id="immutability-test",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
    )
    original_program_id = program.program_id
    original_status = program.status
    original_has_bounty = program.reward.has_bounty

    recommender = ProgramRecommender()
    recommendation = recommender.recommend([program])[0]

    # Use a mocked provider
    mock_provider = MockAnalysisProvider()
    analyst = LLMAnalyst(provider=mock_provider)

    # Run the analysis
    analyst.analyze(program)

    # Verify the program attributes are unchanged
    assert program.program_id == original_program_id
    assert program.status == original_status
    assert program.reward.has_bounty == original_has_bounty


if __name__ == "__main__":
    pytest.main([__file__, "-v"])