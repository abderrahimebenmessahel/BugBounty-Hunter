"""Shared CLI utilities for BugBounty-Hunter."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Optional

from config.settings import Settings
from state.workflow_repository import WorkflowRepository
from agent.workflow_orchestration import WorkflowOrchestrator
from agent.researcher_brief import ResearcherBriefGenerator


def load_settings(config_path: str | Path | None = None) -> Settings:
    """Load settings from config/settings.json with environment variable API keys.
    
    Args:
        config_path: Optional path to an alternate settings file. If provided,
                     loads from that file instead of the default config/settings.json.
    """
    if config_path:
        return Settings.load(Path(config_path))
    explicit_config = __import__("os").environ.get("BBH_CONFIG_PATH")
    if explicit_config:
        return Settings.load(Path(explicit_config))
    return Settings.load()


def get_workflows_dir(settings: Optional[Settings] = None) -> Path:
    """Get the workflows directory from settings or default."""
    if settings is None:
        settings = load_settings()
    data_dir = Path(settings.data_dir)
    return data_dir / "workflows"


def load_workflow_repo(workflows_dir: Optional[Path] = None) -> WorkflowRepository:
    """Load the WorkflowRepository for the given directory."""
    if workflows_dir is None:
        workflows_dir = get_workflows_dir()
    return WorkflowRepository(workflows_dir)


def load_workflow_orchestrator() -> WorkflowOrchestrator:
    """Create a WorkflowOrchestrator with default dependencies."""
    return WorkflowOrchestrator()


def _to_dict_or_raise(obj: Any) -> Any:
    """Serialize a presentation object that declares a ``to_dict`` contract.

    Anything else is genuinely unknown to the serializer and raises, so a
    non-serializable payload still fails loudly instead of being stringified
    into something that looks like data.
    """
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    raise TypeError("object of type %s is not JSON serializable"
                    % type(obj).__name__)


def print_json(obj: Any) -> None:
    """Print object as JSON to stdout."""
    import json
    print(json.dumps(obj, indent=2, ensure_ascii=False,
                     default=_to_dict_or_raise))


def print_error_and_exit(msg: str, code: int = 1) -> None:
    """Print error message to stderr and exit with code."""
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(code)


def format_workflow_table(workflows: list) -> str:
    """Format workflows as a table string."""
    if not workflows:
        return "No workflows found."

    lines = []
    header = f"{'workflow_id':<36} {'program_id':<30} {'state':<20} {'tasks':>4}"
    lines.append(header)
    lines.append("-" * len(header))

    for wf in workflows:
        workflow_id = wf.workflow_id[:36]
        program_id = wf.program_id[:30]
        state = wf.state.value if hasattr(wf.state, 'value') else str(wf.state)
        task_count = len(wf.research_tasks)
        lines.append(f"{workflow_id:<36} {program_id:<30} {state:<20} {task_count:>4}")

    return "\n".join(lines)


def format_task_table(tasks: list) -> str:
    """Format research tasks as a table string."""
    if not tasks:
        return "No tasks found."

    lines = []
    header = f"{'task_id':<36} {'title':<40} {'category':<20} {'priority':<10} {'status':<12} {'op_category':<20}"
    lines.append(header)
    lines.append("-" * len(header))

    for task in tasks:
        task_id = task.task_id[:36]
        title = task.title[:40]
        category = task.category.value if hasattr(task.category, 'value') else str(task.category)
        priority = task.priority.value if hasattr(task.priority, 'value') else str(task.priority)
        status = task.status.value if hasattr(task.status, 'value') else str(task.status)
        op_category = getattr(task, 'operation_category', None)
        op_category_str = op_category.value if op_category and hasattr(op_category, 'value') else str(op_category or "N/A")
        op_category_str = op_category_str[:20]

        lines.append(f"{task_id:<36} {title:<40} {category:<20} {priority:<10} {status:<12} {op_category_str:<20}")

    return "\n".join(lines)


def format_evidence_summary(workflow) -> str:
    """Format evidence summary from workflow."""
    lines = []

    if workflow.evidence_result:
        er = workflow.evidence_result
        lines.append(f"Evidence Result:")
        lines.append(f"  result_id: {er.result_id}")
        lines.append(f"  controlled_request_id: {er.controlled_request_id}")
        lines.append(f"  bounded_plan_id: {er.bounded_plan_id}")
        lines.append(f"  operation_category: {er.operation_category.value}")
        lines.append(f"  status: {er.status.value}")
        lines.append(f"  status_rationale: {er.status_rationale}")
        lines.append(f"  evidence_collected: {len(er.evidence_collected)} items")
        for item in er.evidence_collected:
            lines.append(f"    - {item}")
    else:
        lines.append("Evidence Result: None")

    lines.append("")

    if workflow.evidence_insight:
        ei = workflow.evidence_insight
        lines.append(f"Evidence Insight:")
        lines.append(f"  insight_id: {ei.insight_id}")
        lines.append(f"  confidence: {ei.confidence:.2f}")
        lines.append(f"  facts: {len(ei.facts)}")
        lines.append(f"  observations: {len(ei.observations)}")
        lines.append(f"  information_gaps: {len(ei.information_gaps)}")
        lines.append(f"  restrictions: {len(ei.restrictions)}")
        lines.append(f"  evidence_refs: {len(ei.evidence)}")
    else:
        lines.append("Evidence Insight: None")

    return "\n".join(lines)
