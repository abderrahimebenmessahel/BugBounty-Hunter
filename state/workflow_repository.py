"""File-backed repository for ResearchWorkflow records, built on StateStore."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from agent.workflow_orchestration import ResearchWorkflow

from .store import StateStore


class DuplicateWorkflowError(Exception):
    """Raised when creating a workflow whose workflow_id already exists."""


class WorkflowNotFoundError(Exception):
    """Raised when updating a workflow that does not exist."""


class WorkflowRepository:
    """Local persistence for ResearchWorkflow records.

    Each workflow is stored as one JSON file under *workflows_dir*, keyed by
    workflow_id, via the existing StateStore. ``list``/``find`` return workflows
    in ascending workflow_id order, so results are deterministic.
    """

    def __init__(self, workflows_dir: str | Path) -> None:
        self._store = StateStore(workflows_dir)

    def create(self, workflow: ResearchWorkflow) -> ResearchWorkflow:
        """Store a new workflow. Raises DuplicateWorkflowError if the id exists."""
        if self._store.load(workflow.workflow_id) is not None:
            raise DuplicateWorkflowError(
                f"workflow already exists: {workflow.workflow_id}"
            )
        self._store.save(workflow.workflow_id, workflow.to_dict())
        return workflow

    def get(self, workflow_id: str) -> Optional[ResearchWorkflow]:
        """Return the workflow with this id, or None if it does not exist."""
        data = self._store.load(workflow_id)
        if data is None:
            return None
        return ResearchWorkflow.from_dict(data)

    def update(self, workflow: ResearchWorkflow) -> ResearchWorkflow:
        """Overwrite an existing workflow.

        Raises WorkflowNotFoundError if the workflow was never created.
        """
        if self._store.load(workflow.workflow_id) is None:
            raise WorkflowNotFoundError(f"workflow not found: {workflow.workflow_id}")
        self._store.save(workflow.workflow_id, workflow.to_dict())
        return workflow

    def list(self) -> list[ResearchWorkflow]:
        """Return all workflows in ascending workflow_id order."""
        return [ResearchWorkflow.from_dict(d) for d in self._store.load_all()]

    def find(self, predicate: Callable[[ResearchWorkflow], bool]) -> list[ResearchWorkflow]:
        """Return workflows matching *predicate*, in ascending workflow_id order."""
        return [w for w in self.list() if predicate(w)]