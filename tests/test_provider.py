"""Tests for AI provider abstraction."""

import json
import os

import pytest
import requests

from agent.base import ProviderBase, ProviderResponse
from agent.providers import StubProvider, MockAnalysisProvider, NemotronProvider, NvidiaBuildProvider
from agent.analyst import LLMAnalyst
from agent.router import ProviderRouter
from config.settings import ProviderConfig
from tests.mock_data import make_basic_program
from unittest.mock import Mock, patch


class TestStubProvider:
    def test_stub_returns_success(self):
        stub = StubProvider(name="stub", model="test", api_key_env="NONE")
        resp = stub.complete(prompt="hello")
        assert resp.success is True
        assert "stub" in resp.content
        assert resp.model == "test"
        assert resp.provider == "stub"

    def test_stub_no_env_key_needed(self):
        stub = StubProvider(name="s", model="m", api_key_env="DOES_NOT_EXIST_VAR")
        assert stub.api_key is None
        assert stub.is_available is False


class TestProviderRouter:
    def test_no_providers_returns_failure(self):
        router = ProviderRouter([])
        resp = router.complete(prompt="test")
        assert resp.success is False
        assert "No available" in resp.error

    def test_stub_provider_routes_successfully(self):
        cfg = ProviderConfig(name="stub", model="t", api_key_env="TEST_KEY", priority=1)
        router = ProviderRouter([cfg])
        # StubProvider.is_available is False by default (no key set),
        # so we need to set the env var
        os.environ["TEST_KEY"] = "fake-key-for-testing"
        try:
            stub = StubProvider(name="stub", model="t", api_key_env="TEST_KEY")
            router.register("stub", stub)
            resp = router.complete(prompt="hello")
            assert resp.success is True
        finally:
            os.environ.pop("TEST_KEY", None)

    def test_router_falls_back_on_failure(self):
        class FailingProvider(ProviderBase):
            def complete(self, prompt, system="", temperature=0.2, max_tokens=4096):
                return ProviderResponse(
                    content="", model=self.model, provider=self.name,
                    success=False, error="boom",
                )

        os.environ["KEY_A"] = "a"
        os.environ["KEY_B"] = "b"
        try:
            cfgs = [
                ProviderConfig(name="fail", model="f", api_key_env="KEY_A", priority=1),
                ProviderConfig(name="stub", model="s", api_key_env="KEY_B", priority=2),
            ]
            router = ProviderRouter(cfgs)
            router.register("fail", FailingProvider("fail", "f", "KEY_A"))
            router.register("stub", StubProvider("stub", "s", "KEY_B"))
            resp = router.complete(prompt="test")
            assert resp.success is True
            assert resp.provider == "stub"
        finally:
            os.environ.pop("KEY_A", None)
            os.environ.pop("KEY_B", None)


class TestMockAnalysisProvider:
    def test_mock_provider_returns_success(self):
        provider = MockAnalysisProvider(name="mock", model="mock-test", api_key_env="MOCK_KEY")
        resp = provider.complete(prompt="any prompt")
        assert resp.success is True
        assert resp.content == provider._mock_response
        assert resp.model == "mock-test"
        assert resp.provider == "mock"

    def test_mock_provider_content_is_valid_json(self):
        provider = MockAnalysisProvider()
        resp = provider.complete(prompt="test")
        # Should be able to parse as JSON
        data = json.loads(resp.content)
        # Check expected keys
        expected_keys = {
            "program_id",
            "facts",
            "observations",
            "information_gaps",
            "restrictions",
            "areas_of_interest",
            "confidence",
            "evidence",
            "analyst_type",
            "model",
        }
        assert set(data.keys()) == expected_keys
        assert isinstance(data["confidence"], float)
        assert 0.0 <= data["confidence"] <= 1.0
        assert isinstance(data["evidence"], list)
        assert all(isinstance(e, str) for e in data["evidence"])

    def test_mock_provider_deterministic(self):
        provider = MockAnalysisProvider()
        resp1 = provider.complete(prompt="first")
        resp2 = provider.complete(prompt="second")
        assert resp1.content == resp2.content

    def test_mock_provider_ignore_temperature_max_tokens(self):
        provider = MockAnalysisProvider()
        # Even if we change temperature and max_tokens, the response should be the same
        resp1 = provider.complete(prompt="test", temperature=0.0, max_tokens=10)
        resp2 = provider.complete(prompt="test", temperature=1.0, max_tokens=100)
        assert resp1.content == resp2.content


class TestNemotronProvider:
    def test_nemotron_provider_instantiation(self):
        provider = NemotronProvider()
        assert provider.name == "nemotron"
        assert provider.model == "nvidia/nemotron-3-super-120b-a12b:free"
        assert provider.api_key_env == "OPENROUTER_API_KEY"

    def test_nemotron_provider_missing_api_key(self):
        # Ensure the environment variable is not set
        old_val = os.environ.pop("OPENROUTER_API_KEY", None)
        try:
            provider = NemotronProvider()
            assert provider.api_key is None
            assert provider.is_available is False
            resp = provider.complete(prompt="test")
            assert resp.success is False
            assert "API key not found" in resp.error
        finally:
            if old_val is not None:
                os.environ["OPENROUTER_API_KEY"] = old_val

    def test_nemotron_provider_successful_response(self):
        # Mock the requests.post call
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.return_value = {
                "choices": [
                    {
                        "message": {
                            "content": "This is the generated text."
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 20,
                    "total_tokens": 30
                }
            }
            mock_post.return_value = mock_response

            # Set the API key in the environment
            os.environ["OPENROUTER_API_KEY"] = "test-key"
            try:
                provider = NemotronProvider(name="test-nemotron", model="test-model")
                resp = provider.complete(
                    prompt="Hello world",
                    system="You are a helpful assistant",
                    temperature=0.5,
                    max_tokens=100
                )
                assert resp.success is True
                assert resp.content == "This is the generated text."
                assert resp.model == "test-model"
                assert resp.provider == "test-nemotron"
                assert resp.usage == {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30}

                # Check that the request was made with the correct parameters
                mock_post.assert_called_once()
                args, kwargs = mock_post.call_args
                assert args[0] == "https://openrouter.ai/api/v1/chat/completions"
                assert kwargs["headers"]["Authorization"] == "Bearer test-key"
                assert kwargs["headers"]["Content-Type"] == "application/json"
                payload = kwargs["json"]
                assert payload["model"] == "test-model"
                assert payload["temperature"] == 0.5
                assert payload["max_tokens"] == 100
                assert len(payload["messages"]) == 2
                assert payload["messages"][0]["role"] == "system"
                assert payload["messages"][0]["content"] == "You are a helpful assistant"
                assert payload["messages"][1]["role"] == "user"
                assert payload["messages"][1]["content"] == "Hello world"
            finally:
                os.environ.pop("OPENROUTER_API_KEY", None)

    def test_nemotron_provider_http_error(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 401
            mock_response.text = "Unauthorized"
            mock_post.return_value = mock_response

            os.environ["OPENROUTER_API_KEY"] = "test-key"
            try:
                provider = NemotronProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "HTTP 401: Unauthorized" in resp.error
            finally:
                os.environ.pop("OPENROUTER_API_KEY", None)

    def test_nemotron_provider_request_exception(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_post.side_effect = requests.exceptions.ConnectionError("Connection failed")

            os.environ["OPENROUTER_API_KEY"] = "test-key"
            try:
                provider = NemotronProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "Request failed: Connection failed" in resp.error
            finally:
                os.environ.pop("OPENROUTER_API_KEY", None)

    def test_nemotron_provider_invalid_json(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.side_effect = json.JSONDecodeError("Expecting value", "", 0)
            mock_post.return_value = mock_response

            os.environ["OPENROUTER_API_KEY"] = "test-key"
            try:
                provider = NemotronProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "Invalid JSON response" in resp.error
            finally:
                os.environ.pop("OPENROUTER_API_KEY", None)

    def test_nemotron_provider_unexpected_response_format(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.return_value = {"unexpected": "structure"}
            mock_post.return_value = mock_response

            os.environ["OPENROUTER_API_KEY"] = "test-key"
            try:
                provider = NemotronProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "Unexpected response format" in resp.error
            finally:
                os.environ.pop("OPENROUTER_API_KEY", None)

    def test_nemotron_provider_credential_safety(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_post.side_effect = requests.exceptions.ConnectionError("Connection failed")

            os.environ["OPENROUTER_API_KEY"] = "secret-key"
            try:
                provider = NemotronProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "secret-key" not in resp.error
                assert "Connection failed" in resp.error
            finally:
                os.environ.pop("OPENROUTER_API_KEY", None)

    def test_nemotron_provider_with_llm_analyst(self):
        # Mock the provider's complete method to return a fixed JSON string
        with patch.object(NemotronProvider, "complete") as mock_complete:
            mock_complete.return_value = ProviderResponse(
                content=json.dumps({
                    "program_id": "test-llm",
                    "facts": "Test facts",
                    "observations": "Test observations",
                    "information_gaps": "Test gaps",
                    "restrictions": "Test restrictions",
                    "areas_of_interest": "Test areas",
                    "confidence": 0.75,
                    "evidence": ["e1", "e2"],
                    "analyst_type": "test-analyst",
                    "model": "test-model"
                }),
                model="test-model",
                provider="nemotron",
                success=True
            )

            os.environ["OPENROUTER_API_KEY"] = "test-key"
            try:
                provider = NemotronProvider()
                analyst = LLMAnalyst(provider=provider, analyst_type="test-analyst", model="test-model")
                program = make_basic_program("test-llm")
                result = analyst.analyze(program)
                assert result.program_id == "test-llm"
                assert result.facts == "Test facts"
                assert result.observations == "Test observations"
                assert result.information_gaps == "Test gaps"
                assert result.restrictions == "Test restrictions"
                assert result.areas_of_interest == "Test areas"
                assert result.confidence == 0.75
                assert result.evidence == ["e1", "e2"]
                assert result.analyst_type == "test-analyst"
                assert result.model == "test-model"
            finally:
                os.environ.pop("OPENROUTER_API_KEY", None)


class TestNvidiaBuildProvider:
    def test_nvidia_build_provider_instantiation(self):
        provider = NvidiaBuildProvider()
        assert provider.name == "nvidia-build"
        assert provider.model == "nvidia/nemotron-3-ultra-550b-a55b"
        assert provider.api_key_env == "NVIDIA_BUILD_API_KEY"
        assert provider.base_url == "https://integrate.api.nvidia.com/v1/chat/completions"

    def test_nvidia_build_provider_custom_parameters(self):
        provider = NvidiaBuildProvider(
            name="custom-nvidia",
            model="custom-model",
            api_key_env="CUSTOM_NVIDIA_KEY",
            timeout_seconds=60
        )
        assert provider.name == "custom-nvidia"
        assert provider.model == "custom-model"
        assert provider.api_key_env == "CUSTOM_NVIDIA_KEY"
        assert provider.timeout == 60
        assert provider.base_url == "https://integrate.api.nvidia.com/v1/chat/completions"

    def test_nvidia_build_provider_missing_api_key(self):
        # Ensure the environment variable is not set
        old_val = os.environ.pop("NVIDIA_BUILD_API_KEY", None)
        try:
            provider = NvidiaBuildProvider()
            assert provider.api_key is None
            assert provider.is_available is False
            resp = provider.complete(prompt="test")
            assert resp.success is False
            assert "API key not found" in resp.error
        finally:
            if old_val is not None:
                os.environ["NVIDIA_BUILD_API_KEY"] = old_val

    def test_nvidia_build_provider_successful_response(self):
        # Mock the requests.post call
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.return_value = {
                "choices": [
                    {
                        "message": {
                            "content": "This is the generated analysis from NVIDIA Build."
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 15,
                    "completion_tokens": 25,
                    "total_tokens": 40
                }
            }
            mock_post.return_value = mock_response

            # Set the API key in the environment, remembering what was there
            old_val = os.environ.get("NVIDIA_BUILD_API_KEY")
            os.environ["NVIDIA_BUILD_API_KEY"] = "synthetic_fixture_test-nvidia-key"
            try:
                provider = NvidiaBuildProvider(name="test-nvidia", model="test-model")
                resp = provider.complete(
                    prompt="Analyze this program",
                    system="You are a security analyst",
                    temperature=0.3,
                    max_tokens=500
                )
                assert resp.success is True
                assert resp.content == "This is the generated analysis from NVIDIA Build."
                assert resp.model == "test-model"
                assert resp.provider == "test-nvidia"
                assert resp.usage == {"prompt_tokens": 15, "completion_tokens": 25, "total_tokens": 40}

                # Check that the request was made with the correct parameters
                mock_post.assert_called_once()
                args, kwargs = mock_post.call_args
                assert args[0] == "https://integrate.api.nvidia.com/v1/chat/completions"
                assert kwargs["headers"]["Authorization"] == "Bearer synthetic_fixture_test-nvidia-key"
                assert kwargs["headers"]["Content-Type"] == "application/json"
                payload = kwargs["json"]
                assert payload["model"] == "test-model"
                assert payload["temperature"] == 0.3
                assert payload["max_tokens"] == 500
                assert len(payload["messages"]) == 2
                assert payload["messages"][0]["role"] == "system"
                assert payload["messages"][0]["content"] == "You are a security analyst"
                assert payload["messages"][1]["role"] == "user"
                assert payload["messages"][1]["content"] == "Analyze this program"
            finally:
                # Restore the previous value, never remove the variable: the
                # operator's real key is part of the session environment and
                # popping it silently breaks every later test that reports on
                # provider availability.
                if old_val is not None:
                    os.environ["NVIDIA_BUILD_API_KEY"] = old_val
                else:
                    os.environ.pop("NVIDIA_BUILD_API_KEY", None)

    def test_nvidia_build_provider_http_error(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 401
            mock_response.text = "Unauthorized"
            mock_post.return_value = mock_response

            old_val = os.environ.get("NVIDIA_BUILD_API_KEY")
            os.environ["NVIDIA_BUILD_API_KEY"] = "test-key"
            try:
                provider = NvidiaBuildProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "HTTP 401: Unauthorized" in resp.error
            finally:
                # Restore the previous value, never remove the variable: the
                # operator's real key is part of the session environment and
                # popping it silently breaks every later test that reports on
                # provider availability.
                if old_val is not None:
                    os.environ["NVIDIA_BUILD_API_KEY"] = old_val
                else:
                    os.environ.pop("NVIDIA_BUILD_API_KEY", None)

    def test_nvidia_build_provider_request_exception(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_post.side_effect = requests.exceptions.ConnectionError("Connection failed")

            old_val = os.environ.get("NVIDIA_BUILD_API_KEY")
            os.environ["NVIDIA_BUILD_API_KEY"] = "test-key"
            try:
                provider = NvidiaBuildProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "Request failed: Connection failed" in resp.error
            finally:
                # Restore the previous value, never remove the variable: the
                # operator's real key is part of the session environment and
                # popping it silently breaks every later test that reports on
                # provider availability.
                if old_val is not None:
                    os.environ["NVIDIA_BUILD_API_KEY"] = old_val
                else:
                    os.environ.pop("NVIDIA_BUILD_API_KEY", None)

    def test_nvidia_build_provider_invalid_json(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.side_effect = json.JSONDecodeError("Expecting value", "", 0)
            mock_post.return_value = mock_response

            old_val = os.environ.get("NVIDIA_BUILD_API_KEY")
            os.environ["NVIDIA_BUILD_API_KEY"] = "test-key"
            try:
                provider = NvidiaBuildProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "Invalid JSON response" in resp.error
            finally:
                # Restore the previous value, never remove the variable: the
                # operator's real key is part of the session environment and
                # popping it silently breaks every later test that reports on
                # provider availability.
                if old_val is not None:
                    os.environ["NVIDIA_BUILD_API_KEY"] = old_val
                else:
                    os.environ.pop("NVIDIA_BUILD_API_KEY", None)

    def test_nvidia_build_provider_unexpected_response_format(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.return_value = {"unexpected": "structure"}
            mock_post.return_value = mock_response

            old_val = os.environ.get("NVIDIA_BUILD_API_KEY")
            os.environ["NVIDIA_BUILD_API_KEY"] = "test-key"
            try:
                provider = NvidiaBuildProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "Unexpected response format" in resp.error
            finally:
                # Restore the previous value, never remove the variable: the
                # operator's real key is part of the session environment and
                # popping it silently breaks every later test that reports on
                # provider availability.
                if old_val is not None:
                    os.environ["NVIDIA_BUILD_API_KEY"] = old_val
                else:
                    os.environ.pop("NVIDIA_BUILD_API_KEY", None)

    def test_nvidia_build_provider_credential_safety(self):
        with patch("agent.providers.requests.post") as mock_post:
            mock_post.side_effect = requests.exceptions.ConnectionError("Connection failed")

            old_val = os.environ.get("NVIDIA_BUILD_API_KEY")
            os.environ["NVIDIA_BUILD_API_KEY"] = "secret-nvidia-key"
            try:
                provider = NvidiaBuildProvider()
                resp = provider.complete(prompt="test")
                assert resp.success is False
                assert "secret-nvidia-key" not in resp.error
                assert "Connection failed" in resp.error
            finally:
                # Restore the previous value, never remove the variable: the
                # operator's real key is part of the session environment and
                # popping it silently breaks every later test that reports on
                # provider availability.
                if old_val is not None:
                    os.environ["NVIDIA_BUILD_API_KEY"] = old_val
                else:
                    os.environ.pop("NVIDIA_BUILD_API_KEY", None)

    def test_nvidia_build_provider_with_llm_analyst(self):
        # Mock the provider's complete method to return a fixed JSON string
        with patch.object(NvidiaBuildProvider, "complete") as mock_complete:
            mock_complete.return_value = ProviderResponse(
                content=json.dumps({
                    "program_id": "test-nvidia-llm",
                    "facts": "Test facts from NVIDIA Build",
                    "observations": "Test observations from NVIDIA Build",
                    "information_gaps": "Test gaps from NVIDIA Build",
                    "restrictions": "Test restrictions from NVIDIA Build",
                    "areas_of_interest": "Test areas from NVIDIA Build",
                    "confidence": 0.85,
                    "evidence": ["nvidia-evidence-1", "nvidia-evidence-2"],
                    "analyst_type": "nvidia-build-analyst",
                    "model": "nvidia/nemotron-3-ultra-550b-a55b"
                }),
                model="nvidia/nemotron-3-ultra-550b-a55b",
                provider="nvidia-build",
                success=True
            )

            old_val = os.environ.get("NVIDIA_BUILD_API_KEY")
            os.environ["NVIDIA_BUILD_API_KEY"] = "test-key"
            try:
                provider = NvidiaBuildProvider()
                # Use the custom analyst_type matching the expected value
                analyst = LLMAnalyst(provider=provider, analyst_type="nvidia-build-analyst", model=provider.model)
                program = make_basic_program("test-nvidia-llm")
                result = analyst.analyze(program)
                assert result.program_id == "test-nvidia-llm"
                assert result.facts == "Test facts from NVIDIA Build"
                assert result.observations == "Test observations from NVIDIA Build"
                assert result.information_gaps == "Test gaps from NVIDIA Build"
                assert result.restrictions == "Test restrictions from NVIDIA Build"
                assert result.areas_of_interest == "Test areas from NVIDIA Build"
                assert result.confidence == 0.85
                assert result.evidence == ["nvidia-evidence-1", "nvidia-evidence-2"]
                assert result.analyst_type == "nvidia-build-analyst"
                assert result.model == "nvidia/nemotron-3-ultra-550b-a55b"
            finally:
                # Restore the previous value, never remove the variable: the
                # operator's real key is part of the session environment and
                # popping it silently breaks every later test that reports on
                # provider availability.
                if old_val is not None:
                    os.environ["NVIDIA_BUILD_API_KEY"] = old_val
                else:
                    os.environ.pop("NVIDIA_BUILD_API_KEY", None)

    def test_nvidia_build_provider_different_endpoint_config(self):
        """Test that the endpoint is correctly configured for NVIDIA Build."""
        provider = NvidiaBuildProvider()
        assert "integrate.api.nvidia.com" in provider.base_url
        assert "/v1/chat/completions" in provider.base_url
        assert "openrouter.ai" not in provider.base_url

    def test_nvidia_build_provider_model_name(self):
        """Test that the correct model name is used."""
        provider = NvidiaBuildProvider()
        assert provider.model == "nvidia/nemotron-3-ultra-550b-a55b"
        # Should be different from NemotronProvider's OpenRouter model
        nemotron = NemotronProvider()
        assert provider.model != nemotron.model
