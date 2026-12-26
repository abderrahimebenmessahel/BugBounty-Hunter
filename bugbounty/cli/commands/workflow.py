"""Read-only workflow inspection commands for BugBounty-Hunter CLI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

from bugbounty.cli.utils import (
    load_settings,
    load_workflow_repo,
    load_workflow_orchestrator,
    print_json,
    print_error_and_exit,
    format_workflow_table,
    format_task_table,
    format_evidence_summary,
    get_workflows_dir,
)
from agent.researcher_brief import ResearcherBriefGenerator
from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from agent.approval_gate import DecisionType
from agent.security_test_case import TestCaseValidationStatus
from agent.vulnerability_assessment import VulnerabilityAssessmentStatus
from agent.hunting_planner import plan_hunting_candidates
from agent.highvalue_planner import plan_high_value_candidates
from agent.highvalue_testcase_conversion import assess_highvalue_candidate_conversion
from agent.operator_mission_selection import (
    merge_candidate_mission_lists, present_candidate_missions,
    present_high_value_candidate_missions, select_candidate_mission,
)


def cmd_workflow_list(args: argparse.Namespace) -> int:
    """List all workflows with optional filters."""
    try:
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)

        workflows = repo.list()

        # Apply filters
        if args.program_id:
            workflows = [w for w in workflows if w.program_id == args.program_id]

        if args.state:
            try:
                state_enum = WorkflowState(args.state)
                workflows = [w for w in workflows if w.state == state_enum]
            except ValueError:
                print_error_and_exit(f"Invalid state: {args.state}. Valid states: {[s.value for s in WorkflowState]}", 2)

        if args.limit:
            workflows = workflows[:args.limit]

        if args.json:
            print_json([w.to_dict() for w in workflows])
        else:
            print(format_workflow_table(workflows))

        return 0

    except Exception as e:
        print_error_and_exit(f"Failed to list workflows: {e}", 1)


def cmd_workflow_show(args: argparse.Namespace) -> int:
    """Show full workflow details."""
    try:
        workflows_dir = get_workflows_dir()
        repo = load_workflow_repo(workflows_dir)

        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)

        if args.json:
            print_json(workflow.to_dict())
        else:
            # Print human-readable summary
            print(f"Workflow ID: {workflow.workflow_id}")
            print(f"Program ID: {workflow.program_id}")
            print(f"State: {workflow.state.value}")
            print(f"Execution History: {workflow.execution_history}")
            if workflow.error_rationale:
                print(f"Error: {workflow.error_rationale}")
            print(f"Recommendation: {workflow.recommendation}")
            print(f"Analysis: {workflow.analysis_result}")
            print(f"Research Tasks: {len(workflow.research_tasks)}")
            print(f"Hypotheses: {len(workflow.hypotheses)}")
            print(f"Evidence Insights: {len(workflow.evidence_insights)}")
            print(f"Reasoning Insights: {len(workflow.reasoning_insights)}")
            print(f"Strategies: {len(workflow.strategies)}")
            print(f"Task Decision: {workflow.task_decision}")
            print(f"Bounded Plan: {workflow.bounded_research_plan is not None}")
            print(f"Controlled Request: {workflow.controlled_research_request is not None}")
            print(f"Evidence Result: {workflow.evidence_result is not None}")
            print(f"Evidence Insight: {workflow.evidence_insight is not None}")
            print(f"Processed Evidence Insight IDs: {workflow.processed_evidence_insight_ids}")

        return 0

    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to show workflow: {e}", 1)


def cmd_workflow_brief(args: argparse.Namespace) -> int:
    """Show researcher brief for a workflow."""
    try:
        workflows_dir = get_workflows_dir()
        repo = load_workflow_repo(workflows_dir)

        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)

        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)

        if args.json:
            # Convert brief to dict
            brief_dict = {
                "program_id": brief.program_id,
                "program_name": brief.program_name,
                "recommendation_summary": brief.recommendation_summary,
                "analysis_summary": brief.analysis_summary,
                "information_gaps": brief.information_gaps,
                "workflow_state": brief.workflow_state,
                "pending_human_decisions": brief.pending_human_decisions,
                "approved_tasks": brief.approved_tasks,
                "evidence_summary": brief.evidence_summary,
                "restrictions": brief.restrictions,
                "provenance_references": brief.provenance_references,
            }
            print_json(brief_dict)
        else:
            print(f"Program: {brief.program_name} ({brief.program_id})")
            print(f"Workflow State: {brief.workflow_state}")
            print(f"Recommendation: {brief.recommendation_summary or 'N/A'}")
            print(f"Analysis: {brief.analysis_summary or 'N/A'}")
            print(f"Information Gaps: {brief.information_gaps or 'N/A'}")
            print(f"Pending Human Decisions: {brief.pending_human_decisions or 'None'}")
            print(f"Approved Tasks: {brief.approved_tasks or 'None'}")
            print(f"Evidence: {brief.evidence_summary or 'None'}")
            print(f"Restrictions: {', '.join(brief.restrictions) if brief.restrictions else 'None'}")
            print(f"Provenance References: {len(brief.provenance_references)} items")
            for ref in brief.provenance_references:
                print(f"  - {ref}")

        return 0

    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to generate brief: {e}", 1)


def cmd_workflow_tasks(args: argparse.Namespace) -> int:
    """List research tasks for a workflow."""
    try:
        workflows_dir = get_workflows_dir()
        repo = load_workflow_repo(workflows_dir)

        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)

        tasks = workflow.research_tasks

        if args.status:
            tasks = [t for t in tasks if t.status.value == args.status]

        if args.json:
            print_json([t.to_dict() for t in tasks])
        else:
            print(format_task_table(tasks))

        return 0

    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to list tasks: {e}", 1)


def cmd_workflow_evidence(args: argparse.Namespace) -> int:
    """Show evidence for a workflow."""
    try:
        workflows_dir = get_workflows_dir()
        repo = load_workflow_repo(workflows_dir)

        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)

        if args.json:
            result = {}
            if workflow.evidence_result:
                result["evidence_result"] = workflow.evidence_result.to_dict()
            if workflow.evidence_insight:
                result["evidence_insight"] = workflow.evidence_insight.to_dict()
            print_json(result)
        else:
            print(format_evidence_summary(workflow))

        return 0

    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to show evidence: {e}", 1)


def cmd_workflow_hunt(args: argparse.Namespace) -> int:
    """Expose existing hunting planning and selection without execution."""
    actions = sum(bool(value) for value in (
        args.target, args.plan_parameter_discovery, args.present,
        args.select_candidate,
    ))
    if actions != 1:
        print_error_and_exit(
            "Specify exactly one of --target, --plan-parameter-discovery, "
            "--present, or --select-candidate.", 2)
    if args.select_candidate and not args.operator:
        print_error_and_exit("--operator is required with --select-candidate.", 2)

    try:
        repo = load_workflow_repo(get_workflows_dir(load_settings()))
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        if workflow.program is None or workflow.program.program_id != workflow.program_id:
            print_error_and_exit("Workflow has no matching persisted Program.", 1)
        orchestrator = load_workflow_orchestrator()

        if args.target:
            updated = orchestrator.plan_bootstrap_evidence(workflow, args.target)
            repo.update(updated)
            result = {
                "workflow_id": updated.workflow_id,
                "program": updated.program.to_dict(),
                "scope": updated.program.scope.to_dict() if updated.program.scope else None,
                "stage": "bootstrap_planned", "state": updated.state.value,
                "research_tasks": [task.to_dict() for task in updated.research_tasks],
            }
        elif args.plan_parameter_discovery:
            updated = orchestrator.plan_parameter_discovery_evidence(workflow)
            repo.update(updated)
            result = {
                "workflow_id": updated.workflow_id,
                "stage": "parameter_discovery_planned", "state": updated.state.value,
                "research_tasks": [task.to_dict() for task in updated.research_tasks],
            }
        else:
            hunting_plan = plan_hunting_candidates(workflow)
            high_value_plan = plan_high_value_candidates(workflow)
            # Honest per-candidate conversion assessment (Phase 33): states the
            # exact blocker for each candidate rather than letting a candidate be
            # mistaken for an executable test.  Every assessment is
            # not_convertible_yet/blocked by design; it never mints a test case.
            conversion_assessments = tuple(
                assess_highvalue_candidate_conversion(candidate, workflow, high_value_plan)
                for candidate in high_value_plan.candidates
            )
            standard_presentation = present_candidate_missions(
                workflow.program, hunting_plan)
            high_value_projection = present_high_value_candidate_missions(
                workflow.program, high_value_plan)
            presentation = merge_candidate_mission_lists(
                standard_presentation, high_value_projection.candidate_missions)
            if args.select_candidate:
                mission_state = None
                if args.mission_id:
                    from agent.mission_control import load_mission_state
                    mission_state = load_mission_state(
                        Path(get_workflows_dir(load_settings())).parent / "missions",
                        args.mission_id)
                    if mission_state is None:
                        print_error_and_exit(
                            f"Mission state not found: {args.mission_id}", 1)
                selected = select_candidate_mission(
                    presentation, args.select_candidate, args.operator,
                    mission_state=mission_state)
                result = {"workflow_id": workflow.workflow_id,
                          "selected_mission": selected.to_dict()}
            else:
                result = {
                    "workflow_id": workflow.workflow_id,
                    "program": workflow.program.to_dict(),
                    "scope": workflow.program.scope.to_dict() if workflow.program.scope else None,
                    "hunting_plan": hunting_plan.to_dict(),
                    "high_value_plan": high_value_plan.to_dict(),
                    "candidate_missions": presentation.to_dict(),
                    "high_value_projection": high_value_projection.to_dict(),
                    "high_value_conversion_assessments": [
                        item.to_dict() for item in conversion_assessments
                    ],
                }
            if not args.json and not args.select_candidate:
                print(presentation.to_markdown())
                print("\nHigh-value candidate projection:")
                for mission in high_value_projection.candidate_missions.missions:
                    print(f"- selectable: {mission.candidate_id} ({mission.capability})")
                for candidate_id, reason in high_value_projection.non_selectable:
                    print(f"- non-selectable: {candidate_id} ({reason})")
                if conversion_assessments:
                    print("\nHigh-value conversion assessment (honest blockers):")
                    for item in conversion_assessments:
                        blocker = item.blocker.value if item.blocker else "none"
                        print(f"- {item.candidate_id[:16]}... [{item.capability}] "
                              f"{item.status.value} ({blocker})")
                return 0

        print_json(result)
        return 0
    except ValueError as e:
        print_error_and_exit(f"Hunting workflow failed: {e}", 1)
    except Exception as e:
        print_error_and_exit(f"Hunting workflow failed: {e}", 1)


# =============================================================================
# State-changing commands: approve / reject
# =============================================================================

def _ensure_awaiting_approval(orchestrator: WorkflowOrchestrator, workflow) -> "ResearchWorkflow":
    """Advance workflow to AWAITING_APPROVAL state if needed."""
    if workflow.state == WorkflowState.CREATED:
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
    elif workflow.state == WorkflowState.PLANNED:
        workflow = orchestrator.await_human_approval(workflow)
    elif workflow.state == WorkflowState.AWAITING_APPROVAL:
        pass  # Already in correct state
    else:
        print_error_and_exit(
            f"Cannot approve/reject from state {workflow.state.value}. "
            f"Workflow must be in AWAITING_APPROVAL state (or CREATED/PLANNED to auto-advance).",
            1
        )
    return workflow


def _record_decision_and_persist(
    repo,
    orchestrator: WorkflowOrchestrator,
    workflow,
    task_id: str,
    decision: DecisionType,
    reviewer: str,
    rationale: str,
    json_output: bool
) -> int:
    """Record human decision and persist the resulting workflow."""
    # Validate task exists in workflow
    task = None
    for t in workflow.research_tasks:
        if t.task_id == task_id:
            task = t
            break
    
    if task is None:
        print_error_and_exit(f"Task {task_id} not found in workflow", 1)
    
    # Record the human decision
    try:
        new_workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task_id,
            decision=decision,
            reviewer=reviewer,
            rationale=rationale
        )
    except ValueError as e:
        print_error_and_exit(f"Failed to record decision: {e}", 1)
    
    # Persist the updated workflow
    try:
        repo.update(new_workflow)
    except Exception as e:
        print_error_and_exit(f"Failed to persist workflow: {e}", 1)
    
    # Output results
    if json_output:
        result = {
            "workflow_id": new_workflow.workflow_id,
            "task_id": task_id,
            "decision": decision.value,
            "reviewer": reviewer,
            "rationale": rationale,
            "new_state": new_workflow.state.value,
            "task_decision": new_workflow.task_decision.to_dict() if new_workflow.task_decision else None,
        }
        print_json(result)
    else:
        print(f"=== Decision Recorded ===")
        print(f"Workflow ID:  {new_workflow.workflow_id}")
        print(f"Task ID:      {task_id}")
        print(f"Decision:     {decision.value.upper()}")
        print(f"Reviewer:     {reviewer}")
        print(f"Rationale:    {rationale}")
        print(f"New State:    {new_workflow.state.value}")
        if new_workflow.task_decision:
            print(f"Decision ID:  {new_workflow.task_decision.task_id}")
            print(f"Timestamp:    {new_workflow.execution_history[-1] if new_workflow.execution_history else 'N/A'}")
    
    return 0


def cmd_workflow_approve(args: argparse.Namespace) -> int:
    """Approve a research task for a workflow."""
    try:
        # Validate required arguments
        if not args.reviewer:
            print_error_and_exit("--reviewer is required", 2)
        if not args.rationale:
            print_error_and_exit("--rationale is required", 2)
        
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Ensure workflow is in AWAITING_APPROVAL state
        workflow = _ensure_awaiting_approval(orchestrator, workflow)
        
        # Record approval decision and persist
        return _record_decision_and_persist(
            repo, orchestrator, workflow,
            args.task_id, DecisionType.APPROVED,
            args.reviewer, args.rationale, args.json
        )
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to approve task: {e}", 1)


def cmd_workflow_reject(args: argparse.Namespace) -> int:
    """Reject a research task for a workflow."""
    try:
        # Validate required arguments
        if not args.reviewer:
            print_error_and_exit("--reviewer is required", 2)
        if not args.rationale:
            print_error_and_exit("--rationale is required", 2)
        
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Ensure workflow is in AWAITING_APPROVAL state
        workflow = _ensure_awaiting_approval(orchestrator, workflow)
        
        # Record rejection decision and persist
        return _record_decision_and_persist(
            repo, orchestrator, workflow,
            args.task_id, DecisionType.REJECTED,
            args.reviewer, args.rationale, args.json
        )
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to reject task: {e}", 1)


def cmd_workflow_authorize(args: argparse.Namespace) -> int:
    """Authorize an approved research task through the authorization gate."""
    try:
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Authorize the task using existing orchestration
        try:
            new_workflow = orchestrator.authorize_task(workflow)
        except ValueError as e:
            print_error_and_exit(f"Authorization failed: {e}", 1)
        
        # Persist the updated workflow
        try:
            repo.update(new_workflow)
        except Exception as e:
            print_error_and_exit(f"Failed to persist workflow: {e}", 1)
        
        # Output results
        task_id = new_workflow.task_decision.task_id if new_workflow.task_decision else "unknown"
        
        if args.json:
            result = {
                "workflow_id": new_workflow.workflow_id,
                "task_id": task_id,
                "state": new_workflow.state.value,
                "bounded_research_plan": new_workflow.bounded_research_plan.to_dict() if new_workflow.bounded_research_plan else None,
                "controlled_research_request": new_workflow.controlled_research_request.to_dict() if new_workflow.controlled_research_request else None,
                "authorization_rationale": new_workflow.bounded_research_plan.authorization_rationale if new_workflow.bounded_research_plan else (new_workflow.error_rationale or "Authorization blocked"),
            }
            print_json(result)
        else:
            print(f"=== Authorization Result ===")
            print(f"Workflow ID:    {new_workflow.workflow_id}")
            print(f"Task ID:        {task_id}")
            print(f"State:          {new_workflow.state.value}")
            if new_workflow.bounded_research_plan:
                print(f"Bounded Plan:   {new_workflow.bounded_research_plan.task_id}")
                print(f"Authorization:  {new_workflow.bounded_research_plan.authorization_decision.value.upper()}")
                print(f"Rationale:      {new_workflow.bounded_research_plan.authorization_rationale}")
                print(f"Operation:      {new_workflow.bounded_research_plan.operation_category}")
            if new_workflow.controlled_research_request:
                print(f"Controlled Req: {new_workflow.controlled_research_request.request_id}")
                print(f"Operation:      {new_workflow.controlled_research_request.operation_category.value}")
            if new_workflow.state == WorkflowState.BLOCKED:
                print(f"Error:          {new_workflow.error_rationale}")
        
        return 0 if new_workflow.state == WorkflowState.EXECUTING else 1
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to authorize task: {e}", 1)


def cmd_workflow_generate_tests(args: argparse.Namespace) -> int:
    """Generate bounded security test cases from workflow intelligence (V6.0)."""
    try:
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Generate security test cases using existing orchestration
        try:
            new_workflow = orchestrator.generate_security_test_cases(workflow)
        except ValueError as e:
            print_error_and_exit(f"Test case generation failed: {e}", 1)
        
        # Persist the updated workflow
        try:
            repo.update(new_workflow)
        except Exception as e:
            print_error_and_exit(f"Failed to persist workflow: {e}", 1)
        
        # Output results
        test_cases = new_workflow.security_test_cases
        
        if args.json:
            result = {
                "workflow_id": new_workflow.workflow_id,
                "state": new_workflow.state.value,
                "test_cases": [tc.to_dict() for tc in test_cases],
                "total_generated": len(test_cases),
                "valid_count": len([tc for tc in test_cases if tc.validation_status.value == "valid"]),
                "by_operation": {},
            }
            # Group by operation category
            for tc in test_cases:
                op = tc.operation_category.value
                if op not in result["by_operation"]:
                    result["by_operation"][op] = 0
                result["by_operation"][op] += 1
            print_json(result)
        else:
            print(f"=== Security Test Case Generation (V6.0) ===")
            print(f"Workflow ID:    {new_workflow.workflow_id}")
            print(f"State:          {new_workflow.state.value}")
            print(f"Total Generated: {len(test_cases)}")
            valid_count = len([tc for tc in test_cases if tc.validation_status.value == "valid"])
            print(f"Valid:          {valid_count}")
            print(f"Invalid:        {len(test_cases) - valid_count}")
            
            if test_cases:
                print(f"\nTest Cases:")
                for i, tc in enumerate(test_cases, 1):
                    status_marker = "✓" if tc.validation_status.value == "valid" else "✗"
                    print(f"  {i}. {status_marker} {tc.test_case_id[:16]}... [{tc.operation_category.value}]")
                    print(f"     Objective: {tc.test_objective}")
                    if tc.validation_status.value != "valid":
                        print(f"     Validation: {tc.validation_status.value} - {tc.validation_rationale}")
                    if tc.test_parameters.get("target_url"):
                        print(f"     Target URL: {tc.test_parameters['target_url']}")
        
        return 0
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to generate test cases: {e}", 1)


def cmd_workflow_execute_tests(args: argparse.Namespace) -> int:
    """Execute bounded security test cases through the canonical controlled execution pipeline (V6.1)."""
    try:
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Validate workflow has security test cases
        if not workflow.security_test_cases:
            print_error_and_exit("No security test cases found in workflow. Run 'generate-tests' first.", 1)
        
        # Check for valid test cases
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        if not valid_cases:
            print_error_and_exit("No VALID security test cases to execute.", 1)
        
        # Parse test case IDs if provided
        test_case_ids = None
        if args.test_case_id:
            test_case_ids = [args.test_case_id]
        
        # Execute security test cases using existing orchestration
        try:
            new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=test_case_ids)
        except ValueError as e:
            print_error_and_exit(f"Test case execution failed: {e}", 1)
        
        # Persist the updated workflow
        try:
            repo.update(new_workflow)
        except Exception as e:
            print_error_and_exit(f"Failed to persist workflow: {e}", 1)
        
        # Output results
        test_case_results = new_workflow.test_case_evidence_results
        
        if args.json:
            result = {
                "workflow_id": new_workflow.workflow_id,
                "state": new_workflow.state.value,
                "total_executed": len(test_case_results),
                "results": {},
                "by_operation": {},
                "by_status": {},
            }
            for tc_id, er in test_case_results.items():
                result["results"][tc_id] = er.to_dict()
                op = er.operation_category.value
                if op not in result["by_operation"]:
                    result["by_operation"][op] = 0
                result["by_operation"][op] += 1
                status = er.status.value
                if status not in result["by_status"]:
                    result["by_status"][status] = 0
                result["by_status"][status] += 1
            print_json(result)
        else:
            print(f"=== Security Test Case Execution (V6.1) ===")
            print(f"Workflow ID:    {new_workflow.workflow_id}")
            print(f"State:          {new_workflow.state.value}")
            print(f"Total Executed: {len(test_case_results)}")
            
            # Summary by status
            status_counts = {}
            for er in test_case_results.values():
                status_counts[er.status.value] = status_counts.get(er.status.value, 0) + 1
            for status, count in status_counts.items():
                print(f"  {status.upper()}: {count}")
            
            if test_case_results:
                print(f"\nTest Case Results:")
                for i, (tc_id, er) in enumerate(test_case_results.items(), 1):
                    status_marker = {"completed": "✓", "no_evidence": "○", "blocked": "✗", "failed": "✗"}.get(er.status.value, "?")
                    print(f"  {i}. {status_marker} {tc_id[:16]}... [{er.operation_category.value}]")
                    print(f"     Status: {er.status.value} - {er.status_rationale}")
                    if er.evidence_collected:
                        print(f"     Evidence: {len(er.evidence_collected)} items")
                        for ev in er.evidence_collected[:3]:
                            print(f"       - {ev}")
                        if len(er.evidence_collected) > 3:
                            print(f"       ... and {len(er.evidence_collected) - 3} more")
        
        return 0
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to execute test cases: {e}", 1)


def cmd_workflow_assess(args: argparse.Namespace) -> int:
    """Assess vulnerability hypotheses from executed test case evidence (V6.2)."""
    try:
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Validate workflow has test case evidence results
        if not workflow.test_case_evidence_results:
            print_error_and_exit("No test case evidence results found. Run 'execute-tests' first.", 1)
        
        if not workflow.hypotheses:
            print_error_and_exit("No hypotheses found in workflow.", 1)
        
        # Assess vulnerabilities
        try:
            new_workflow = orchestrator.assess_vulnerabilities(workflow)
        except ValueError as e:
            print_error_and_exit(f"Vulnerability assessment failed: {e}", 1)
        
        # Persist the updated workflow
        try:
            repo.update(new_workflow)
        except Exception as e:
            print_error_and_exit(f"Failed to persist workflow: {e}", 1)
        
        # Output results
        assessments = new_workflow.vulnerability_assessments
        
        if args.json:
            result = {
                "workflow_id": new_workflow.workflow_id,
                "state": new_workflow.state.value,
                "total_assessed": len(assessments),
                "assessments": {},
                "by_status": {},
            }
            for hyp_id, assessment in assessments.items():
                result["assessments"][hyp_id] = assessment.to_dict()
                status = assessment.status.value
                if status not in result["by_status"]:
                    result["by_status"][status] = 0
                result["by_status"][status] += 1
            print_json(result)
        else:
            print(f"=== Vulnerability Assessment (V6.2) ===")
            print(f"Workflow ID:    {new_workflow.workflow_id}")
            print(f"State:          {new_workflow.state.value}")
            print(f"Total Assessed: {len(assessments)}")
            
            # Summary by status
            status_counts = {}
            for assessment in assessments.values():
                status_counts[assessment.status.value] = status_counts.get(assessment.status.value, 0) + 1
            for status, count in status_counts.items():
                print(f"  {status.upper()}: {count}")
            
            if assessments:
                print(f"\nAssessments:")
                for i, (hyp_id, assessment) in enumerate(assessments.items(), 1):
                    status_marker = {
                        "confirmed": "✓", 
                        "potential": "⚠", 
                        "needs_more_evidence": "○", 
                        "rejected": "✗", 
                        "inconclusive": "?"
                    }.get(assessment.status.value, "?")
                    print(f"  {i}. {status_marker} {hyp_id[:16]}... [{assessment.status.value.upper()}]")
                    print(f"     Rationale: {assessment.rationale}")
                    if assessment.supporting_evidence:
                        print(f"     Supporting Evidence: {len(assessment.supporting_evidence)} items")
                        for ev in assessment.supporting_evidence[:3]:
                            print(f"       - {ev}")
                        if len(assessment.supporting_evidence) > 3:
                            print(f"       ... and {len(assessment.supporting_evidence) - 3} more")
                    if assessment.contradicting_evidence:
                        print(f"     Contradicting Evidence: {len(assessment.contradicting_evidence)} items")
                    if assessment.missing_expected_evidence:
                        print(f"     Missing Expected: {len(assessment.missing_expected_evidence)} items")
        
        return 0
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to assess vulnerabilities: {e}", 1)


def cmd_workflow_generate_evidence_insight(args: argparse.Namespace) -> int:
    """Generate evidence insight from collected evidence (V4.2/V5.10 feedback loop)."""
    try:
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Validate workflow has evidence
        if not workflow.evidence_result and not workflow.test_case_evidence_results:
            print_error_and_exit("No evidence results found. Run 'execute-tests' first.", 1)
        
        # Generate evidence insight
        try:
            new_workflow = orchestrator.generate_evidence_insight(workflow)
        except ValueError as e:
            print_error_and_exit(f"Evidence insight generation failed: {e}", 1)
        
        # Persist the updated workflow
        try:
            repo.update(new_workflow)
        except Exception as e:
            print_error_and_exit(f"Failed to persist workflow: {e}", 1)
        
        # Output results
        insights = new_workflow.evidence_insights
        latest_insight = new_workflow.evidence_insight
        
        if args.json:
            result = {
                "workflow_id": new_workflow.workflow_id,
                "state": new_workflow.state.value,
                "total_insights": len(insights),
                "latest_insight": latest_insight.to_dict() if latest_insight else None,
                "insights": [ei.to_dict() for ei in insights],
            }
            print_json(result)
        else:
            print(f"=== Evidence Insight Generated ===")
            print(f"Workflow ID:    {new_workflow.workflow_id}")
            print(f"State:          {new_workflow.state.value}")
            print(f"Total Insights: {len(insights)}")
            
            if latest_insight:
                print(f"\nLatest Insight:")
                print(f"  ID:            {latest_insight.insight_id}")
                print(f"  Profile:       {latest_insight.test_profile or 'N/A'}")
                print(f"  Observation:   {latest_insight.observation_type or 'N/A'}")
                print(f"  Confidence:    {latest_insight.confidence:.2f}")
                print(f"  Facts:         {latest_insight.facts[:100]}...")
                print(f"  Observations:  {latest_insight.observations[:100]}...")
                print(f"  Gaps:          {latest_insight.information_gaps[:100]}...")
                print(f"  Restrictions:  {latest_insight.restrictions[:100]}...")
                if latest_insight.extracted_metadata:
                    print(f"  Extracted Metadata: {len(latest_insight.extracted_metadata)} fields")
                    for k, v in list(latest_insight.extracted_metadata.items())[:5]:
                        print(f"    {k}: {v}")
                    if len(latest_insight.extracted_metadata) > 5:
                        print(f"    ... and {len(latest_insight.extracted_metadata) - 5} more")
        
        return 0
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to generate evidence insight: {e}", 1)


def _record_test_case_decision_and_persist(
    repo: WorkflowRepository,
    orchestrator: WorkflowOrchestrator,
    workflow: "ResearchWorkflow",
    test_case_id: str,
    decision: DecisionType,
    reviewer: str,
    rationale: str,
    json_output: bool
) -> int:
    """Record human test case decision and persist the resulting workflow."""
    # Validate test case exists in workflow
    test_case = None
    for tc in workflow.security_test_cases:
        if tc.test_case_id == test_case_id:
            test_case = tc
            break
    
    if test_case is None:
        print_error_and_exit(f"Test case {test_case_id} not found in workflow", 1)
    
    # Record the human decision via orchestrator (all validation happens there)
    try:
        if decision == DecisionType.APPROVED:
            new_workflow = orchestrator.approve_security_test_case(
                workflow,
                test_case_id=test_case_id,
                reviewer=reviewer,
                rationale=rationale
            )
        else:
            new_workflow = orchestrator.reject_security_test_case(
                workflow,
                test_case_id=test_case_id,
                reviewer=reviewer,
                rationale=rationale
            )
    except ValueError as e:
        print_error_and_exit(f"Failed to record decision: {e}", 1)
    
    # Persist the updated workflow
    try:
        repo.update(new_workflow)
    except Exception as e:
        print_error_and_exit(f"Failed to persist workflow: {e}", 1)
    
    # Output results
    decision_record = new_workflow.test_case_decisions.get(test_case_id)
    
    if json_output:
        result = {
            "workflow_id": new_workflow.workflow_id,
            "test_case_id": test_case_id,
            "decision": decision.value,
            "reviewer": reviewer,
            "rationale": rationale,
            "new_state": new_workflow.state.value,
            "test_case_decision": decision_record.to_dict() if decision_record else None,
        }
        print_json(result)
    else:
        print(f"=== Test Case Decision Recorded ===")
        print(f"Workflow ID:       {new_workflow.workflow_id}")
        print(f"Test Case ID:      {test_case_id}")
        print(f"Decision:          {decision.value.upper()}")
        print(f"Reviewer:          {reviewer}")
        print(f"Rationale:         {rationale}")
        print(f"New Workflow State: {new_workflow.state.value}")
        if decision_record:
            print(f"Decision Timestamp: {new_workflow.execution_history[-1] if new_workflow.execution_history else 'N/A'}")
    
    return 0


def cmd_workflow_approve_test_case(args: argparse.Namespace) -> int:
    """Approve an AI-generated security test case (per-test-case human approval)."""
    try:
        # Validate required arguments (argparse enforces required, but double-check)
        if not args.reviewer:
            print_error_and_exit("--reviewer is required", 2)
        if not args.rationale:
            print_error_and_exit("--rationale is required", 2)
        
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Record approval decision and persist
        return _record_test_case_decision_and_persist(
            repo, orchestrator, workflow,
            args.test_case_id, DecisionType.APPROVED,
            args.reviewer, args.rationale, args.json
        )
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to approve test case: {e}", 1)


def cmd_workflow_reject_test_case(args: argparse.Namespace) -> int:
    """Reject an AI-generated security test case (per-test-case human rejection)."""
    try:
        # Validate required arguments (argparse enforces required, but double-check)
        if not args.reviewer:
            print_error_and_exit("--reviewer is required", 2)
        if not args.rationale:
            print_error_and_exit("--rationale is required", 2)
        
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()
        
        # Load workflow
        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)
        
        # Record rejection decision and persist
        return _record_test_case_decision_and_persist(
            repo, orchestrator, workflow,
            args.test_case_id, DecisionType.REJECTED,
            args.reviewer, args.rationale, args.json
        )
        
    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to reject test case: {e}", 1)


def cmd_workflow_replan(args: argparse.Namespace) -> int:
    """Feed collected evidence back into research planning (V5.10 feedback loop).

    An assessment of NEEDS_MORE_EVIDENCE is not a dead end: this returns the
    workflow to ANALYZED so the intelligence pipeline re-runs with the new
    evidence.  It creates no tasks, approvals, authorizations or requests.
    """
    try:
        settings = load_settings()
        workflows_dir = get_workflows_dir(settings)
        repo = load_workflow_repo(workflows_dir)
        orchestrator = load_workflow_orchestrator()

        workflow = repo.get(args.workflow_id)
        if workflow is None:
            print_error_and_exit(f"Workflow not found: {args.workflow_id}", 1)

        if not workflow.evidence_insights:
            print_error_and_exit(
                "No evidence insights found. Generate one with "
                "'generate-evidence-insight' after collecting evidence.", 1)

        try:
            new_workflow = orchestrator.replan_from_evidence(workflow)
        except ValueError as e:
            print_error_and_exit(f"Replan failed: {e}", 1)

        try:
            repo.update(new_workflow)
        except Exception as e:
            print_error_and_exit(f"Failed to persist workflow: {e}", 1)

        unprocessed = [ei.insight_id for ei in new_workflow.evidence_insights
                       if ei.insight_id not in new_workflow.processed_evidence_insight_ids]

        if args.json:
            print_json({
                "workflow_id": new_workflow.workflow_id,
                "state": new_workflow.state.value,
                "unprocessed_evidence_insight_ids": unprocessed,
                "processed_evidence_insight_count": len(
                    new_workflow.processed_evidence_insight_ids),
            })
        else:
            print("=== Research Replan from Evidence (V5.10) ===")
            print(f"Workflow ID:    {new_workflow.workflow_id}")
            print(f"New State:      {new_workflow.state.value}")
            print(f"Unprocessed Insights: {len(unprocessed)}")
            for insight_id in unprocessed[:10]:
                print(f"  - {insight_id}")
            if len(unprocessed) > 10:
                print(f"  ... and {len(unprocessed) - 10} more")
            print("Re-run 'generate-tests' to plan with the new evidence.")

        return 0

    except ValueError as e:
        print_error_and_exit(f"Invalid workflow data: {e}", 2)
    except Exception as e:
        print_error_and_exit(f"Failed to replan: {e}", 1)


def build_workflow_parser(subparsers) -> None:
    """Build the workflow command parser."""
    workflow_parser = subparsers.add_parser("workflow", help="Workflow inspection commands")
    workflow_subparsers = workflow_parser.add_subparsers(dest="workflow_cmd", required=True)

    # workflow list
    list_parser = workflow_subparsers.add_parser("list", help="List all workflows")
    list_parser.add_argument("--program-id", help="Filter by program ID")
    list_parser.add_argument("--state", help="Filter by workflow state")
    list_parser.add_argument("--limit", type=int, help="Limit number of results")
    list_parser.add_argument("--json", action="store_true", help="Output as JSON")
    list_parser.set_defaults(func=cmd_workflow_list)

    # workflow show
    show_parser = workflow_subparsers.add_parser("show", help="Show workflow details")
    show_parser.add_argument("workflow_id", help="Workflow ID")
    show_parser.add_argument("--json", action="store_true", help="Output as JSON")
    show_parser.set_defaults(func=cmd_workflow_show)

    # workflow brief
    brief_parser = workflow_subparsers.add_parser("brief", help="Show researcher brief")
    brief_parser.add_argument("workflow_id", help="Workflow ID")
    brief_parser.add_argument("--json", action="store_true", help="Output as JSON")
    brief_parser.set_defaults(func=cmd_workflow_brief)

    # workflow tasks
    tasks_parser = workflow_subparsers.add_parser("tasks", help="List research tasks")
    tasks_parser.add_argument("workflow_id", help="Workflow ID")
    tasks_parser.add_argument("--status", help="Filter by task status")
    tasks_parser.add_argument("--json", action="store_true", help="Output as JSON")
    tasks_parser.set_defaults(func=cmd_workflow_tasks)

    # workflow evidence
    evidence_parser = workflow_subparsers.add_parser("evidence", help="Show evidence")
    evidence_parser.add_argument("workflow_id", help="Workflow ID")
    evidence_parser.add_argument("--json", action="store_true", help="Output as JSON")
    evidence_parser.set_defaults(func=cmd_workflow_evidence)

    # workflow hunt
    hunt_parser = workflow_subparsers.add_parser(
        "hunt", help="Plan or present the existing human-gated hunting flow")
    hunt_parser.add_argument("workflow_id", help="Persisted workflow ID")
    hunt_parser.add_argument("--target", help="Explicit in-scope HTTPS bootstrap target")
    hunt_parser.add_argument("--plan-parameter-discovery", action="store_true",
                             help="Attach the existing parameter-discovery task from bootstrap evidence")
    hunt_parser.add_argument("--present", action="store_true",
                             help="Display offline hunting and high-value candidate plans")
    hunt_parser.add_argument("--select-candidate", metavar="CANDIDATE_ID",
                             help="Explicitly select one displayed hunting candidate")
    hunt_parser.add_argument("--operator", help="Human operator identity for selection")
    hunt_parser.add_argument("--mission-id", help="Existing persisted mission state to consult during selection")
    hunt_parser.add_argument("--json", action="store_true", help="Output as JSON")
    hunt_parser.set_defaults(func=cmd_workflow_hunt)

    # workflow approve
    approve_parser = workflow_subparsers.add_parser("approve", help="Approve a research task")
    approve_parser.add_argument("workflow_id", help="Workflow ID")
    approve_parser.add_argument("task_id", help="Task ID to approve")
    approve_parser.add_argument("--reviewer", required=True, help="Reviewer identity (required)")
    approve_parser.add_argument("--rationale", required=True, help="Rationale for approval (required)")
    approve_parser.add_argument("--json", action="store_true", help="Output as JSON")
    approve_parser.set_defaults(func=cmd_workflow_approve)

    # workflow reject
    reject_parser = workflow_subparsers.add_parser("reject", help="Reject a research task")
    reject_parser.add_argument("workflow_id", help="Workflow ID")
    reject_parser.add_argument("task_id", help="Task ID to reject")
    reject_parser.add_argument("--reviewer", required=True, help="Reviewer identity (required)")
    reject_parser.add_argument("--rationale", required=True, help="Rationale for rejection (required)")
    reject_parser.add_argument("--json", action="store_true", help="Output as JSON")
    reject_parser.set_defaults(func=cmd_workflow_reject)

    # workflow authorize
    authorize_parser = workflow_subparsers.add_parser("authorize", help="Authorize an approved research task")
    authorize_parser.add_argument("workflow_id", help="Workflow ID")
    authorize_parser.add_argument("--json", action="store_true", help="Output as JSON")
    authorize_parser.set_defaults(func=cmd_workflow_authorize)

    # workflow generate-tests
    generate_tests_parser = workflow_subparsers.add_parser("generate-tests", help="Generate bounded security test cases")
    generate_tests_parser.add_argument("workflow_id", help="Workflow ID")
    generate_tests_parser.add_argument("--json", action="store_true", help="Output as JSON")
    generate_tests_parser.set_defaults(func=cmd_workflow_generate_tests)

    # workflow execute-tests
    execute_tests_parser = workflow_subparsers.add_parser("execute-tests", help="Execute bounded security test cases")
    execute_tests_parser.add_argument("workflow_id", help="Workflow ID")
    execute_tests_parser.add_argument("--test-case-id", help="Execute specific test case ID (must belong to workflow)")
    execute_tests_parser.add_argument("--json", action="store_true", help="Output as JSON")
    execute_tests_parser.set_defaults(func=cmd_workflow_execute_tests)

    # workflow assess
    assess_parser = workflow_subparsers.add_parser("assess", help="Assess vulnerability hypotheses from test evidence (V6.2)")
    assess_parser.add_argument("workflow_id", help="Workflow ID")
    assess_parser.add_argument("--json", action="store_true", help="Output as JSON")
    assess_parser.set_defaults(func=cmd_workflow_assess)

    # workflow generate-evidence-insight
    generate_insight_parser = workflow_subparsers.add_parser("generate-evidence-insight", help="Generate evidence insight from collected evidence (V4.2/V5.10 feedback loop)")
    generate_insight_parser.add_argument("workflow_id", help="Workflow ID")
    generate_insight_parser.add_argument("--json", action="store_true", help="Output as JSON")
    generate_insight_parser.set_defaults(func=cmd_workflow_generate_evidence_insight)

    # workflow approve-test-case
    approve_tc_parser = workflow_subparsers.add_parser("approve-test-case", help="Approve an AI-generated security test case (per-test-case human approval)")
    approve_tc_parser.add_argument("workflow_id", help="Workflow ID")
    approve_tc_parser.add_argument("test_case_id", help="SecurityTestCase ID to approve")
    approve_tc_parser.add_argument("--reviewer", required=True, help="Reviewer identity (required)")
    approve_tc_parser.add_argument("--rationale", required=True, help="Rationale for approval (required)")
    approve_tc_parser.add_argument("--json", action="store_true", help="Output as JSON")
    approve_tc_parser.set_defaults(func=cmd_workflow_approve_test_case)

    # workflow reject-test-case
    reject_tc_parser = workflow_subparsers.add_parser("reject-test-case", help="Reject an AI-generated security test case (per-test-case human rejection)")
    reject_tc_parser.add_argument("workflow_id", help="Workflow ID")
    reject_tc_parser.add_argument("test_case_id", help="SecurityTestCase ID to reject")
    reject_tc_parser.add_argument("--reviewer", required=True, help="Reviewer identity (required)")
    reject_tc_parser.add_argument("--rationale", required=True, help="Rationale for rejection (required)")
    reject_tc_parser.add_argument("--json", action="store_true", help="Output as JSON")
    reject_tc_parser.set_defaults(func=cmd_workflow_reject_test_case)

    # workflow replan
    replan_parser = workflow_subparsers.add_parser(
        "replan", help="Return a COMPLETED workflow to ANALYZED with new evidence insights (V5.10 feedback loop)")
    replan_parser.add_argument("workflow_id", help="Workflow ID")
    replan_parser.add_argument("--json", action="store_true", help="Output as JSON")
    replan_parser.set_defaults(func=cmd_workflow_replan)
