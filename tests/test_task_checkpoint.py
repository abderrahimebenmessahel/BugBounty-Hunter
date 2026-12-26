"""Tests for task creation, checkpoint save/load, and resume-after-failure."""

import pytest
from models.task import Task, TaskStatus, TaskStage
from state.checkpoint import CheckpointManager


class TestTaskCreation:
    def test_create_task_default_state(self):
        task = Task(description="test task")
        assert task.status == TaskStatus.CREATED
        assert task.stage == TaskStage.INIT
        assert task.progress == 0.0
        assert task.error == ""
        assert task.retry.count == 0
        assert task.task_id  # non-empty
        assert task.created_at
        assert task.updated_at

    def test_task_lifecycle_start_complete(self):
        task = Task(description="lifecycle")
        task.start()
        assert task.status == TaskStatus.RUNNING
        task.set_progress(50.0)
        assert task.progress == 50.0
        task.complete()
        assert task.status == TaskStatus.COMPLETED
        assert task.progress == 100.0

    def test_task_lifecycle_pause_resume(self):
        task = Task(description="pause-resume")
        task.start()
        assert task.status == TaskStatus.RUNNING
        task.pause()
        assert task.status == TaskStatus.PAUSED
        task.resume()
        assert task.status == TaskStatus.RUNNING

    def test_task_lifecycle_fail_resume(self):
        task = Task(description="fail-resume")
        task.start()
        task.fail("API timeout")
        assert task.status == TaskStatus.FAILED
        assert task.error == "API timeout"
        assert task.retry.count == 1
        task.resume()
        assert task.status == TaskStatus.RUNNING
        assert task.error == ""


class TestCheckpoint:
    def test_save_and_load_checkpoint(self, tmp_project):
        cp_dir = tmp_project / "checkpoints"
        mgr = CheckpointManager(cp_dir)
        task = Task(description="cp-test", task_id="abc123")
        task.start()
        task.set_stage(TaskStage.ANALYSIS)
        task.set_progress(42.0)
        task.save_checkpoint('{"page": 3}')

        mgr.save(task, aux_data={"next_url": "https://example.com/p3"})

        loaded = mgr.load_task("abc123")
        assert loaded is not None
        assert loaded.status == TaskStatus.RUNNING
        assert loaded.stage == TaskStage.ANALYSIS
        assert loaded.progress == 42.0
        assert loaded.checkpoint == '{"page": 3}'

    def test_resume_failed_task(self, tmp_project):
        cp_dir = tmp_project / "checkpoints"
        mgr = CheckpointManager(cp_dir)
        task = Task(description="will-fail", task_id="fail99")
        task.start()
        task.fail("connection reset")
        mgr.save(task)

        resumed = mgr.resume_task("fail99")
        assert resumed is not None
        assert resumed.status == TaskStatus.RUNNING
        assert resumed.retry.count == 1

    def test_load_nonexistent_returns_none(self, tmp_project):
        mgr = CheckpointManager(tmp_project / "checkpoints")
        assert mgr.load_task("nonexistent") is None

    def test_resume_non_resumable_returns_task_as_is(self, tmp_project):
        cp_dir = tmp_project / "checkpoints"
        mgr = CheckpointManager(cp_dir)
        task = Task(description="already-done", task_id="done01")
        task.start()
        task.complete()
        mgr.save(task)

        resumed = mgr.resume_task("done01")
        assert resumed.status == TaskStatus.COMPLETED

    def test_full_lifecycle_created_running_checkpointed_failed_resumed_completed(
        self, tmp_project
    ):
        mgr = CheckpointManager(tmp_project / "checkpoints")
        task = Task(description="full lifecycle", task_id="life01")
        assert task.status == TaskStatus.CREATED

        task.start()
        assert task.status == TaskStatus.RUNNING

        task.save_checkpoint('{"step": 2}')
        mgr.save(task)
        checkpointed = mgr.load_task("life01")
        assert checkpointed is not None
        assert checkpointed.checkpoint == '{"step": 2}'

        task.fail("simulated provider failure")
        assert task.status == TaskStatus.FAILED
        mgr.save(task)

        resumed = mgr.resume_task("life01")
        assert resumed is not None
        assert resumed.status == TaskStatus.RUNNING

        resumed.complete()
        mgr.save(resumed)
        final = mgr.load_task("life01")
        assert final is not None
        assert final.status == TaskStatus.COMPLETED
        assert final.progress == 100.0
