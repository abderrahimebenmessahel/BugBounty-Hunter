"""Offline tests for the operator-only Eternal preparation command."""

from unittest.mock import Mock

import pytest

from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
from models.program import Platform, Program, ProgramStatus
from models.scope import AssetType, Scope, ScopeAsset
from prepare_eternal_workflow import PreparationError, prepare_workflow
from state.program_repository import ProgramRepository
from state.workflow_repository import WorkflowRepository


def _program() -> Program:
    return Program(
        program_id="2943",
        name="Eternal",
        platform=Platform.HACKERONE,
        status=ProgramStatus.ACTIVE,
        scope=Scope(
            program_id="2943",
            in_scope=[ScopeAsset("winecellar.zomato.com", AssetType.URL)],
            out_of_scope=[ScopeAsset("outside.example", AssetType.DOMAIN)],
        ),
    )


def _transport() -> HttpHackerOneScopeTransport:
    transport = HttpHackerOneScopeTransport(
        base_url="https://api.hackerone.test/v1",
        username="fixture-user",
        api_token="fixture-token",
        max_pages=1,
        max_retries=0,
    )
    response = Mock()
    response.status_code = 200
    response.headers = {"X-Request-ID": "offline-scope-response"}
    response.json.return_value = {"data": [], "links": {}}
    transport._make_request = Mock(return_value=response)
    return transport


def test_preparation_uses_transport_provenance_and_persists_created_workflow(tmp_path):
    programs = ProgramRepository(tmp_path / "programs")
    workflows = WorkflowRepository(tmp_path / "workflows")
    programs.create(_program())
    transport = _transport()

    metadata = prepare_workflow(programs, workflows, transport)

    assert metadata.program_id == "2943"
    assert metadata.workflow_state == "created"
    assert metadata.provenance_classification == "execution_authorized"
    assert metadata.transport_type == "HttpHackerOneScopeTransport"
    assert (metadata.in_scope_count, metadata.out_of_scope_count) == (1, 1)
    assert workflows.get(metadata.workflow_id) is not None
    transport._make_request.assert_called_once()


def test_preparation_refuses_existing_program_workflow_before_transport_fetch(tmp_path):
    programs = ProgramRepository(tmp_path / "programs")
    workflows = WorkflowRepository(tmp_path / "workflows")
    programs.create(_program())
    first = prepare_workflow(programs, workflows, _transport())
    duplicate_transport = _transport()

    with pytest.raises(PreparationError, match="duplicate preparation workflow"):
        prepare_workflow(programs, workflows, duplicate_transport)

    assert workflows.get(first.workflow_id) is not None
    duplicate_transport._make_request.assert_not_called()
