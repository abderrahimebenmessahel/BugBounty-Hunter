"""Deterministic storage-resolution tests for the CLI and workflow runner.

All alternate stores are supplied through an explicit temporary config file;
the checked-in default configuration is never mutated by these tests.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from agent.workflow_orchestration import ResearchWorkflow
from bugbounty.cli.utils import get_workflows_dir, load_settings
from config import settings as settings_module
from config.settings import PROJECT_ROOT, Settings
from state.workflow_repository import WorkflowRepository


def _write_settings(path: Path, data_dir: Path) -> Path:
    path.write_text(json.dumps({
        "project_name": "BugBounty-Hunter",
        "version": "5.13.0",
        "data_dir": str(data_dir),
        "log_dir": str(data_dir / "logs"),
        "report_dir": str(data_dir / "reports"),
        "providers": [],
        "default_provider": "",
    }), encoding="utf-8")
    return path


def test_default_configuration_resolves_to_project_persistent_store():
    settings = Settings.load()
    assert Path(settings.data_dir) == (PROJECT_ROOT / "data").resolve()
    assert get_workflows_dir(settings) == (PROJECT_ROOT / "data" / "workflows").resolve()


def test_default_configuration_rejects_temp_or_missing_data_dir(tmp_path, monkeypatch):
    project = tmp_path / "project"
    config_dir = project / "config"
    config_dir.mkdir(parents=True)
    monkeypatch.setattr(settings_module, "PROJECT_ROOT", project)

    _write_settings(config_dir / "settings.json", tmp_path / "ephemeral")
    with pytest.raises(ValueError, match="temporary directory"):
        Settings.load()

    (config_dir / "settings.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="data_dir"):
        Settings.load()


def test_explicit_test_store_is_isolated_and_cli_reads_runner_workflow(tmp_path):
    data_dir = tmp_path / "isolated-data"
    config_path = _write_settings(tmp_path / "test-settings.json", data_dir)
    settings = Settings.load(config_path)
    workflows_dir = get_workflows_dir(settings)
    workflow = ResearchWorkflow(workflow_id="storage-process-boundary", program_id="test-program")
    WorkflowRepository(workflows_dir).create(workflow)

    env = os.environ.copy()
    env["BBH_CONFIG_PATH"] = str(config_path)
    result = subprocess.run(
        ["python", "-m", "bugbounty", "workflow", "show", workflow.workflow_id, "--json"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, env=env, timeout=30,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["workflow_id"] == workflow.workflow_id
    # A fresh repository proves persistence across the subprocess boundary.
    assert WorkflowRepository(workflows_dir).get(workflow.workflow_id) is not None


def test_explicit_config_is_required_for_alternate_cli_store(tmp_path, monkeypatch):
    config_path = _write_settings(tmp_path / "alternate.json", tmp_path / "alternate-data")
    monkeypatch.setenv("BBH_CONFIG_PATH", str(config_path))
    assert Path(load_settings().data_dir) == (tmp_path / "alternate-data").resolve()

    monkeypatch.setenv("BBH_CONFIG_PATH", str(tmp_path / "missing.json"))
    with pytest.raises(ValueError, match="does not exist"):
        load_settings()
