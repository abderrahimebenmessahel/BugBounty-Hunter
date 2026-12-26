from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .store import StateStore
from models.task import Task, TaskStatus


class CheckpointManager:
    """Manages task checkpoints so a failed or paused task can be resumed.

    Every checkpoint is a JSON file containing the full Task state plus
    arbitrary auxiliary data supplied by the caller.
    """

    def __init__(self, checkpoints_dir: str | Path) -> None:
        self.store = StateStore(checkpoints_dir)

    def save(self, task: Task, aux_data: dict | None = None) -> Path:
        """Persist a task and its optional auxiliary data as a checkpoint."""
        payload = {
            "task": task.to_dict(),
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "aux": aux_data or {},
        }
        return self.store.save(task.task_id, payload)

    def load(self, task_id: str) -> Optional[dict]:
        """Load a checkpoint by task ID.  Returns None if not found."""
        return self.store.load(task_id)

    def load_task(self, task_id: str) -> Optional[Task]:
        """Load and deserialize the Task from a checkpoint."""
        data = self.load(task_id)
        if data is None:
            return None
        return Task.from_dict(data["task"])

    def list_task_ids(self) -> list[str]:
        return self.store.list_ids()

    def delete(self, task_id: str) -> bool:
        return self.store.delete(task_id)

    def resume_task(self, task_id: str) -> Task | None:
        """Load a failed/paused task from checkpoint and transition it to running.

        Returns None if the task is not in a resumable state.
        """
        task = self.load_task(task_id)
        if task is None:
            return None
        if task.status not in (TaskStatus.FAILED, TaskStatus.PAUSED):
            return task  # return as-is, caller decides
        task.resume()
        self.save(task)
        return task
