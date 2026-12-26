"""Phase 66: offline tests for multi-instance workflow preparation.

Program identity does NOT imply workflow uniqueness: a single program may
back several independently provenanced bounded research workflows.  These
tests are fully offline -- the HackerOne scope transport is real (so its
provenance is genuinely EXECUTION_AUTHORIZED via the locked trusted-transport
registry) but its single HTTP seam is mocked, so no network, DNS, credential,
or target contact occurs.
"""

from unittest.mock import Mock

import pytest

from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
from models.program import Platform, Program, ProgramStatus
from models.scope import AssetType, Scope, ScopeAsset
from prepare_eternal_workflow import PreparationError, prepare_workflow
from state.program_repository import ProgramRepository
from state.workflow_repository import WorkflowRepository


ROOT_TARGET = "https://gitlab.com/"
DEEP_TARGET = "https://gitlab.com/api/v4/projects/gitlab-org%2Fgitlab"


def _gitlab_program() -> Program:
    return Program(
        program_id="264",
        name="GitLab",
        platform=Platform.HACKERONE,
        status=ProgramStatus.ACTIVE,
        scope=Scope(
            program_id="264",
            in_scope=[ScopeAsset("gitlab.com", AssetType.URL)],
            out_of_scope=[ScopeAsset("outside.example", AssetType.DOMAIN)],
        ),
    )


def _other_program() -> Program:
    return Program(
        program_id="8156",
        name="flipkart",
        platform=Platform.HACKERONE,
        status=ProgramStatus.ACTIVE,
        scope=Scope(
            program_id="8156",
            in_scope=[ScopeAsset("www.flipkart.com", AssetType.URL)],
            out_of_scope=[],
        ),
    )


def _transport(request_id: str = "offline-scope-response") -> HttpHackerOneScopeTransport:
    """Real registered transport with only its HTTP seam mocked (offline)."""
    transport = HttpHackerOneScopeTransport(
        base_url="https://api.hackerone.test/v1",
        username="fixture-user",
        api_token="fixture-token",
        max_pages=1,
        max_retries=0,
    )
    response = Mock()
    response.status_code = 200
    response.headers = {"X-Request-ID": request_id}
    response.json.return_value = {"data": [], "links": {}}
    transport._make_request = Mock(return_value=response)
    return transport


@pytest.fixture()
def repos(tmp_path):
    programs = ProgramRepository(tmp_path / "programs")
    workflows = WorkflowRepository(tmp_path / "workflows")
    programs.create(_gitlab_program())
    return programs, workflows


def _prepare_root(programs, workflows):
    """The pre-existing, root-bound instance (stands in for 9e84615d)."""
    return prepare_workflow(
        programs, workflows, _transport("root-acquisition"),
        program_id="264", handle="gitlab", instance_label="root-bootstrap")


def _prepare_deep(programs, workflows):
    """The new, deep-endpoint instance."""
    return prepare_workflow(
        programs, workflows, _transport("deep-acquisition"),
        program_id="264", handle="gitlab", instance_label="deep-endpoint")


# 1. A program may have multiple independent workflows.
def test_program_may_have_multiple_independent_workflows(repos):
    programs, workflows = repos
    first = _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)

    both = workflows.find(lambda w: w.program_id == "264")
    assert len(both) == 2
    assert {w.workflow_id for w in both} == {first.workflow_id, second.workflow_id}


# 2. A second workflow gets a fresh workflow ID.
def test_second_workflow_gets_fresh_workflow_id(repos):
    programs, workflows = repos
    first = _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)

    assert second.workflow_id != first.workflow_id
    assert second.existing_workflow_ids == (first.workflow_id,)


# 3. A second workflow gets fresh execution-authorized provenance.
def test_second_workflow_gets_fresh_execution_authorized_provenance(repos):
    programs, workflows = repos
    _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)

    assert second.provenance_classification == "execution_authorized"
    assert second.transport_type == "HttpHackerOneScopeTransport"

    persisted = workflows.get(second.workflow_id)
    assert persisted.provenance_token is not None
    assert persisted.provenance_token.is_execution_authorized()


# 4. Provenance is not copied from the old workflow.
def test_provenance_is_not_copied_from_existing_workflow(repos):
    programs, workflows = repos
    first = _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)

    old = workflows.get(first.workflow_id).provenance_token
    new = workflows.get(second.workflow_id).provenance_token
    # Independent acquisitions => independent request identity.
    assert old.request_id == "root-acquisition"
    assert new.request_id == "deep-acquisition"
    assert old.request_id != new.request_id
    assert old is not new


# 5. The existing workflow remains unchanged by the new preparation.
def test_existing_workflow_remains_unchanged(repos):
    programs, workflows = repos
    first = _prepare_root(programs, workflows)
    before = workflows.get(first.workflow_id).to_dict()

    _prepare_deep(programs, workflows)

    after = workflows.get(first.workflow_id).to_dict()
    assert after == before


# 6 & 7. Plans stay bound to their own workflow; no target leakage.
def test_root_and_deep_plans_stay_bound_to_their_own_workflow(repos):
    programs, workflows = repos
    first = _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)
    orchestrator = WorkflowOrchestrator()

    root_planned = orchestrator.plan_bootstrap_evidence(
        workflows.get(first.workflow_id), ROOT_TARGET)
    deep_planned = orchestrator.plan_bootstrap_evidence(
        workflows.get(second.workflow_id), DEEP_TARGET)
    workflows.update(root_planned)
    workflows.update(deep_planned)

    root_targets = repr(workflows.get(first.workflow_id).research_tasks)
    deep_targets = repr(workflows.get(second.workflow_id).research_tasks)

    # The deep endpoint never leaks into the root-bound workflow...
    assert "api/v4/projects" not in root_targets
    # ...and the deep workflow really is bound to the deep endpoint.
    assert "api/v4/projects" in deep_targets
    assert root_planned.workflow_id != deep_planned.workflow_id


# 8. Program IDs cannot cross-contaminate.
def test_program_ids_do_not_cross_contaminate(repos):
    programs, workflows = repos
    programs.create(_other_program())

    gitlab = _prepare_deep(programs, workflows)
    other = prepare_workflow(
        programs, workflows, _transport("other-acquisition"),
        program_id="8156", handle="flipkart")

    assert gitlab.program_id == "264"
    assert other.program_id == "8156"
    assert workflows.get(gitlab.workflow_id).program_id == "264"
    assert workflows.get(other.workflow_id).program_id == "8156"
    assert len(workflows.find(lambda w: w.program_id == "264")) == 1
    assert len(workflows.find(lambda w: w.program_id == "8156")) == 1


# 9. Scope fingerprints remain bound to the right program.
def test_scope_remains_bound_to_its_program(repos):
    programs, workflows = repos
    programs.create(_other_program())

    gitlab = _prepare_deep(programs, workflows)
    other = prepare_workflow(
        programs, workflows, _transport("other-acquisition"),
        program_id="8156", handle="flipkart")

    gitlab_scope = workflows.get(gitlab.workflow_id).program.scope
    other_scope = workflows.get(other.workflow_id).program.scope
    assert [a.value for a in gitlab_scope.in_scope] == ["gitlab.com"]
    assert [a.value for a in other_scope.in_scope] == ["www.flipkart.com"]
    assert gitlab_scope.program_id == "264"
    assert other_scope.program_id == "8156"


# 10. Workflow / task / request identities remain distinct.
def test_workflow_task_and_request_identities_are_distinct(repos):
    programs, workflows = repos
    first = _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)
    orchestrator = WorkflowOrchestrator()

    root_planned = orchestrator.plan_bootstrap_evidence(
        workflows.get(first.workflow_id), ROOT_TARGET)
    deep_planned = orchestrator.plan_bootstrap_evidence(
        workflows.get(second.workflow_id), DEEP_TARGET)

    assert root_planned.workflow_id != deep_planned.workflow_id
    root_task_ids = {t.task_id for t in root_planned.research_tasks}
    deep_task_ids = {t.task_id for t in deep_planned.research_tasks}
    assert root_task_ids and deep_task_ids
    assert root_task_ids.isdisjoint(deep_task_ids)

    old_req = workflows.get(first.workflow_id).provenance_token.request_id
    new_req = workflows.get(second.workflow_id).provenance_token.request_id
    assert old_req != new_req


# 11. New workflow starts in the correct pre-execution state.
def test_new_workflow_starts_in_created_state(repos):
    programs, workflows = repos
    _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)

    assert second.workflow_state == "created"
    persisted = workflows.get(second.workflow_id)
    assert persisted.state == WorkflowState.CREATED
    # Never inherits EXECUTING, and carries no execution artifacts.
    assert persisted.state != WorkflowState.EXECUTING
    assert persisted.evidence_result is None
    assert persisted.security_test_cases == []


# 12. hunt --target can plan the deep endpoint on the new workflow.
def test_hunt_target_can_plan_deep_endpoint_on_new_workflow(repos):
    programs, workflows = repos
    _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)

    planned = WorkflowOrchestrator().plan_bootstrap_evidence(
        workflows.get(second.workflow_id), DEEP_TARGET)

    assert planned.state == WorkflowState.PLANNED
    assert "api/v4/projects" in repr(planned.research_tasks)
    assert "bootstrap_evidence_planned" in planned.execution_history


# 13a. Default (unlabelled) preparation still refuses duplicates, pre-fetch.
def test_default_preparation_still_refuses_duplicate_before_fetch(repos):
    programs, workflows = repos
    _prepare_root(programs, workflows)
    guarded = _transport("must-not-be-used")

    with pytest.raises(PreparationError, match="duplicate preparation workflow"):
        prepare_workflow(
            programs, workflows, guarded, program_id="264", handle="gitlab")

    guarded._make_request.assert_not_called()


# 13b. A repeated instance_label is refused before any fetch.
def test_repeated_instance_label_is_refused_before_fetch(repos):
    programs, workflows = repos
    _prepare_deep(programs, workflows)
    guarded = _transport("must-not-be-used")

    with pytest.raises(PreparationError, match="duplicate workflow instance"):
        prepare_workflow(
            programs, workflows, guarded, program_id="264", handle="gitlab",
            instance_label="deep-endpoint")

    guarded._make_request.assert_not_called()
    assert len(workflows.find(lambda w: w.program_id == "264")) == 1


# 13c. A blank instance_label fails closed.
def test_blank_instance_label_fails_closed(repos):
    programs, workflows = repos
    guarded = _transport("must-not-be-used")

    with pytest.raises(PreparationError, match="non-empty string"):
        prepare_workflow(
            programs, workflows, guarded, program_id="264", handle="gitlab",
            instance_label="   ")

    guarded._make_request.assert_not_called()


# 13d. An unknown program still fails closed before any fetch.
def test_unknown_program_fails_closed_before_fetch(repos):
    programs, workflows = repos
    guarded = _transport("must-not-be-used")

    with pytest.raises(PreparationError, match="persisted program and scope"):
        prepare_workflow(
            programs, workflows, guarded, program_id="does-not-exist",
            handle="nope", instance_label="whatever")

    guarded._make_request.assert_not_called()


# 14. Restart/reload preserves both workflows independently.
def test_reload_preserves_both_workflows_independently(repos, tmp_path):
    programs, workflows = repos
    first = _prepare_root(programs, workflows)
    second = _prepare_deep(programs, workflows)
    orchestrator = WorkflowOrchestrator()
    workflows.update(orchestrator.plan_bootstrap_evidence(
        workflows.get(second.workflow_id), DEEP_TARGET))

    # Fresh repository object over the same directory == process restart.
    reloaded = WorkflowRepository(tmp_path / "workflows")
    old = reloaded.get(first.workflow_id)
    new = reloaded.get(second.workflow_id)

    assert old is not None and new is not None
    assert old.workflow_id != new.workflow_id
    assert old.program_id == new.program_id == "264"
    assert old.state == WorkflowState.CREATED
    assert new.state == WorkflowState.PLANNED
    assert old.provenance_token.request_id == "root-acquisition"
    assert new.provenance_token.request_id == "deep-acquisition"
    assert new.provenance_token.is_execution_authorized()
    assert "api/v4/projects" in repr(new.research_tasks)
    assert "api/v4/projects" not in repr(old.research_tasks)
