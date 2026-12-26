from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class TaskStatus(str, Enum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


class TaskStage(str, Enum):
    INIT = "init"
    RECONNAISSANCE = "reconnaissance"
    ANALYSIS = "analysis"
    REPORTING = "reporting"
    CLEANUP = "cleanup"


@dataclass
class RetryInfo:
    count: int = 0
    last_error: str = ""
    last_attempt: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> RetryInfo:
        return cls(**data)


@dataclass
class Task:
    task_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    description: str = ""
    status: TaskStatus = TaskStatus.CREATED
    stage: TaskStage = TaskStage.INIT
    progress: float = 0.0
    checkpoint: Optional[str] = None
    error: str = ""
    retry: RetryInfo = field(default_factory=RetryInfo)
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if isinstance(self.status, str):
            self.status = TaskStatus(self.status)
        if isinstance(self.stage, str):
            self.stage = TaskStage(self.stage)
        if isinstance(self.retry, dict):
            self.retry = RetryInfo.from_dict(self.retry)

    def _touch(self) -> None:
        self.updated_at = datetime.now(timezone.utc).isoformat()

    def start(self) -> None:
        self.status = TaskStatus.RUNNING
        self._touch()

    def pause(self) -> None:
        if self.status == TaskStatus.RUNNING:
            self.status = TaskStatus.PAUSED
            self._touch()

    def resume(self) -> None:
        if self.status in (TaskStatus.PAUSED, TaskStatus.FAILED):
            self.status = TaskStatus.RUNNING
            self.error = ""
            self._touch()

    def complete(self) -> None:
        self.status = TaskStatus.COMPLETED
        self.progress = 100.0
        self._touch()

    def fail(self, error: str = "") -> None:
        self.status = TaskStatus.FAILED
        self.error = error
        self.retry.count += 1
        self.retry.last_error = error
        self.retry.last_attempt = datetime.now(timezone.utc).isoformat()
        self._touch()

    def set_progress(self, progress: float) -> None:
        self.progress = max(0.0, min(100.0, progress))
        self._touch()

    def set_stage(self, stage: TaskStage) -> None:
        self.stage = stage
        self._touch()

    def save_checkpoint(self, checkpoint_data: str) -> None:
        self.checkpoint = checkpoint_data
        self._touch()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        d["stage"] = self.stage.value
        d["retry"] = self.retry.to_dict()
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> Task:
        return cls(**data)

    @classmethod
    def from_json(cls, json_str: str) -> Task:
        return cls.from_dict(json.loads(json_str))
