"""Prepare one persisted workflow instance from genuine HackerOne provenance.

This operator command does not plan a target, approve a task, authorize a
task, create a live authorization, or execute research.  When an operator
explicitly runs it, it makes one bounded HackerOne structured-scope request
solely to obtain the existing transport's provenance token, then persists a
new CREATED workflow for later human review.

Workflow-instance semantics (Phase 66)
--------------------------------------
Program identity does NOT imply workflow uniqueness.  A single program may
back several *independently provenanced* bounded research workflows, each
representing a distinct bounded campaign/plan (for example, one workflow
bound to a site root and a separate workflow bound to a specific documented
deep endpoint).

To keep accidental re-preparation fail-closed while making deliberate
additional instances possible, this command distinguishes two intents:

* Default (``instance_label=None``): refuse when the program already has any
  workflow.  This preserves the original single-instance guard exactly.
* Explicit (``instance_label="..."``): prepare an ADDITIONAL instance whose
  label must not collide with an existing instance for that program.

In both cases the new workflow receives a NEW workflow id and FRESH
execution-authorized provenance obtained from the supplied transport.
Provenance is never copied from an existing workflow, never fabricated, and
never synthesized locally.  Existing workflows are never read-modified,
rewound, or repurposed.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent.workflow_orchestration import WorkflowOrchestrator
from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
from ingestion.transport import ProvenanceClassification, RequestBudget
from state.program_repository import ProgramRepository
from state.workflow_repository import WorkflowRepository


DEFAULT_PROGRAM_ID = "2943"
DEFAULT_HANDLE = "eternal"
DEFAULT_API_BASE_URL = "https://api.hackerone.com/v1"


class PreparationError(ValueError):
    """Fail-closed refusal to create an operator-preparation workflow."""


INSTANCE_LABEL_HISTORY_PREFIX = "prepared_instance:"


@dataclass(frozen=True)
class PreparationMetadata:
    program_id: str
    workflow_id: str
    workflow_state: str
    provenance_classification: str
    transport_type: str
    in_scope_count: int
    out_of_scope_count: int
    instance_label: str | None = None
    existing_workflow_ids: tuple[str, ...] = ()


def _instance_label_of(workflow: Any) -> str | None:
    """Return the explicit instance label recorded on *workflow*, if any.

    The label is recorded in the workflow's existing ``execution_history``
    audit trail, so no schema change is required and older persisted
    workflows simply report ``None``.
    """
    for entry in getattr(workflow, "execution_history", None) or ():
        if isinstance(entry, str) and entry.startswith(INSTANCE_LABEL_HISTORY_PREFIX):
            return entry[len(INSTANCE_LABEL_HISTORY_PREFIX):]
    return None


def prepare_workflow(
    program_repository: ProgramRepository,
    workflow_repository: WorkflowRepository,
    scope_transport: Any,
    *,
    program_id: str = DEFAULT_PROGRAM_ID,
    handle: str = DEFAULT_HANDLE,
    instance_label: str | None = None,
) -> PreparationMetadata:
    """Persist one CREATED workflow with provenance from the supplied transport.

    The caller supplies the existing HackerOne scope transport.  This function
    consumes exactly its first scope response and never mints, serializes, or
    displays a provenance token itself.

    Args:
        instance_label: When ``None`` (default), refuse if the program already
            has any workflow -- the original single-instance guard.  When a
            non-empty string, prepare an ADDITIONAL independent instance for a
            program that may already have workflows; the label must not
            collide with an existing labelled instance for that program.

    The returned workflow is always a NEW id in CREATED state carrying FRESH
    provenance from *scope_transport*.  Existing workflows for the same
    program are read for collision checks only and are never modified.
    """
    program = program_repository.get(program_id)
    if program is None or program.scope is None:
        raise PreparationError("persisted program and scope are required")

    if instance_label is not None:
        if not isinstance(instance_label, str) or not instance_label.strip():
            raise PreparationError("instance_label must be a non-empty string")
        instance_label = instance_label.strip()

    existing = workflow_repository.find(
        lambda workflow: workflow.program_id == program_id)

    if instance_label is None:
        if existing:
            raise PreparationError(
                "refusing to create a duplicate preparation workflow for this "
                "program; pass an explicit instance_label to prepare an "
                "additional independently provenanced workflow instance")
    else:
        collisions = [
            workflow.workflow_id for workflow in existing
            if _instance_label_of(workflow) == instance_label
        ]
        if collisions:
            raise PreparationError(
                "refusing to create a duplicate workflow instance for this "
                f"program; instance_label {instance_label!r} already exists as "
                f"{collisions[0]}")

    try:
        scope_response = next(iter(scope_transport.fetch_scope_for_program(handle)))
    except StopIteration as exc:
        raise PreparationError("scope transport returned no provenance response") from exc

    provenance_token = getattr(scope_response, "provenance_token", None)
    if (provenance_token is None
            or provenance_token.classification
            is not ProvenanceClassification.EXECUTION_AUTHORIZED):
        raise PreparationError("scope transport did not provide execution-authorized provenance")

    workflow = WorkflowOrchestrator().create_workflow(
        program,
        generate_recommendation=False,
        run_analysis=False,
        provenance_token=provenance_token,
    )

    if instance_label is not None:
        # Record the instance label in the EXISTING audit trail so later
        # preparations can detect collisions without a schema change.
        workflow = dataclasses.replace(
            workflow,
            execution_history=list(workflow.execution_history)
            + [f"{INSTANCE_LABEL_HISTORY_PREFIX}{instance_label}"],
        )

    workflow_repository.create(workflow)

    return PreparationMetadata(
        program_id=program.program_id,
        workflow_id=workflow.workflow_id,
        workflow_state=workflow.state.value,
        provenance_classification=provenance_token.classification.value,
        transport_type=provenance_token.transport_type,
        in_scope_count=len(program.scope.in_scope),
        out_of_scope_count=len(program.scope.out_of_scope),
        instance_label=instance_label,
        existing_workflow_ids=tuple(
            workflow.workflow_id for workflow in existing),
    )


def _build_transport() -> HttpHackerOneScopeTransport:
    """Build the existing production transport without exposing credentials."""
    username = os.environ.get("HACKERONE_USERNAME")
    api_token = os.environ.get("HACKERONE_API_TOKEN")
    if not username or not api_token:
        raise PreparationError("required HackerOne credentials are unavailable")
    return HttpHackerOneScopeTransport(
        base_url=os.environ.get("HACKERONE_API_BASE_URL", DEFAULT_API_BASE_URL),
        username=username,
        api_token=api_token,
        timeout=30,
        per_page=100,
        max_pages=1,
        max_retries=0,
        request_budget=RequestBudget(limit=1),
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepare one Eternal workflow; does not contact the target.")
    parser.add_argument("--program-id", default=DEFAULT_PROGRAM_ID)
    parser.add_argument("--handle", default=DEFAULT_HANDLE)
    parser.add_argument(
        "--instance-label",
        default=None,
        help=(
            "Explicitly prepare an ADDITIONAL independently provenanced "
            "workflow instance for a program that may already have "
            "workflows. Existing workflows are never modified. Omit to keep "
            "the fail-closed single-instance behaviour."),
    )
    parser.add_argument("--programs-dir", type=Path, default=Path("data/programs"))
    parser.add_argument("--workflows-dir", type=Path, default=Path("data/workflows"))
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    try:
        metadata = prepare_workflow(
            ProgramRepository(args.programs_dir),
            WorkflowRepository(args.workflows_dir),
            _build_transport(),
            program_id=args.program_id,
            handle=args.handle,
            instance_label=args.instance_label,
        )
    except PreparationError as exc:
        print(f"Preparation refused: {exc}")
        return 1

    print(f"program_id: {metadata.program_id}")
    print(f"workflow_id: {metadata.workflow_id}")
    print(f"workflow_state: {metadata.workflow_state}")
    print(f"instance_label: {metadata.instance_label}")
    print(f"pre_existing_workflow_ids: {list(metadata.existing_workflow_ids)}")
    print(f"provenance_classification: {metadata.provenance_classification}")
    print(f"transport_type: {metadata.transport_type}")
    print(f"scope_counts: in_scope={metadata.in_scope_count}, out_of_scope={metadata.out_of_scope_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
