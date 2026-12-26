"""Researcher Brief layer for BugBounty-Hunter V4.4.

This layer provides a decision support summary of the current research state.
It consumes existing objects only and presents them in a concise format for
researchers to make informed decisions.

The layer does not invent information, perform external operations, or
bypass approval boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from agent.approval_gate import DecisionType, ResearchTaskDecision
from agent.research_planning import ResearchTask
from agent.controlled_execution import BoundedResearchPlan, ControlledResearchRequest
from agent.controlled_evidence import EvidenceResult
from agent.evidence_intelligence import EvidenceInsight
from models.program import Program, Scope
from recommendation import Recommendation
from agent.analyst import AnalysisResult

# Import WorkflowState for runtime use (avoids circular import by importing locally)
from agent.workflow_orchestration import WorkflowState


@dataclass(frozen=True)
class ResearcherBrief:
    """Immutable summary of the current research state for decision support.
    
    This model exists solely for presentation and decision support. It does
    not contain any invented information and only summarizes what is already
    present in the existing objects.
    """
    # Core identity
    program_id: str
    program_name: str
    
    # Input summaries (optional)
    recommendation_summary: Optional[str] = None
    analysis_summary: Optional[str] = None
    information_gaps: Optional[str] = None
    
    # Workflow state (stored as string to avoid circular import)
    workflow_state: str = "created"
    
    # Task status
    pending_human_decisions: List[str] = field(default_factory=list)
    approved_tasks: List[str] = field(default_factory=list)
    
    # Evidence summary
    evidence_summary: Optional[str] = None
    
    # Boundaries and restrictions
    restrictions: List[str] = field(default_factory=list)
    
    # Provenance tracking
    provenance_references: List[str] = field(default_factory=list)


class ResearcherBriefGenerator:
    """Generates ResearcherBrief instances from workflow and related objects.
    
    This generator exists solely to transform existing state into a
    decision-support format. It performs no validation, invents no information,
    and has no side effects.
    """
    
    @staticmethod
    def generate_from_workflow(workflow: ResearchWorkflow) -> ResearcherBrief:
        """Generate a researcher brief from a research workflow.
        
        Args:
            workflow: The research workflow to summarize
            
        Returns:
            ResearcherBrief containing summarized state
        """
        # Program identity
        program_id = workflow.program.program_id
        program_name = workflow.program.name
        
        # Recommendation summary
        recommendation_summary = None
        if workflow.recommendation:
            rec = workflow.recommendation
            recommendation_summary = (
                f"Score: {rec.score}/100, Rank: {rec.rank}. "
                f"Reasons: {', '.join(rec.reasons)}"
            )
        
        # Analysis summary and information gaps
        analysis_summary = None
        information_gaps = None
        if workflow.analysis_result:
            analysis = workflow.analysis_result
            analysis_summary = (
                f"Confidence: {analysis.confidence:.2f}. "
                f"Observations: {analysis.observations[:100]}..."
                if len(analysis.observations) > 100 else
                f"Confidence: {analysis.confidence:.2f}. Observations: {analysis.observations}"
            )
            information_gaps = analysis.information_gaps
        
        # Workflow state
        workflow_state = workflow.state
        
        # Pending human decisions and approved tasks
        pending_human_decisions = []
        approved_tasks = []
        
        if workflow_state == WorkflowState.AWAITING_APPROVAL:
            # All tasks are pending approval when awaiting approval
            pending_human_decisions = [t.task_id for t in workflow.research_tasks]
        elif workflow_state in [
            WorkflowState.APPROVED,
            WorkflowState.EXECUTING,
            WorkflowState.EVIDENCE_COLLECTED,
            WorkflowState.COMPLETED
        ]:
            # If we have a task decision that is approved, that task is approved
            if workflow.task_decision and workflow.task_decision.decision == DecisionType.APPROVED:
                approved_tasks = [workflow.task_decision.task_id]
                # Pending decisions would be other tasks (if any)
                approved_task_id = workflow.task_decision.task_id
                pending_human_decisions = [
                    t.task_id for t in workflow.research_tasks
                    if t.task_id != approved_task_id
                ]
            else:
                # If decision was rejected or no decision, no approved tasks
                # Pending decisions would be none (since we made a decision)
                pass
        # In other states (CREATED, ANALYZED, PLANNED, BLOCKED), no pending/approved tasks
        
        # Evidence summary
        evidence_summary = None
        if workflow.evidence_result:
            evidence = workflow.evidence_result
            evidence_summary = (
                f"Status: {evidence.status.value}. "
                f"Collected {len(evidence.evidence_collected)} evidence items."
            )
            if workflow.evidence_insight:
                insight = workflow.evidence_insight
                evidence_summary += (
                    f" Insight confidence: {insight.confidence:.2f}."
                )
        elif workflow.evidence_insight:
            # Edge case: insight without result (shouldn't happen in normal flow)
            insight = workflow.evidence_insight
            evidence_summary = f"Insight available (confidence: {insight.confidence:.2f})"
        
        # Restrictions
        restrictions = []
        # From program scope
        if workflow.program.scope:
            restrictions.extend([r.value for r in workflow.program.scope.restrictions])
        # From program level
        restrictions.extend(workflow.program.restrictions)
        # From bounded plan if exists (more specific)
        if workflow.bounded_research_plan:
            restrictions.extend(workflow.bounded_research_plan.applicable_restrictions)
        # Deduplicate while preserving order
        seen = set()
        unique_restrictions = []
        for r in restrictions:
            if r not in seen:
                seen.add(r)
                unique_restrictions.append(r)
        restrictions = unique_restrictions
        
        # Provenance references
        provenance_references = []
        # Helper to convert evidence reference to string
        def ev_ref_to_str(ev_ref) -> str:
            return f"{ev_ref.evidence_type.value}:{ev_ref.source_field}={ev_ref.source_value}"
        
        # From bounded plan
        if workflow.bounded_research_plan:
            for ev_ref in workflow.bounded_research_plan.evidence_references:
                provenance_references.append(ev_ref_to_str(ev_ref))
        # From controlled request
        if workflow.controlled_research_request:
            for ev_ref in workflow.controlled_research_request.evidence_references:
                provenance_references.append(ev_ref_to_str(ev_ref))
        # From evidence result
        if workflow.evidence_result:
            for ev_ref in workflow.evidence_result.evidence_references:
                provenance_references.append(ev_ref_to_str(ev_ref))
        # From research tasks
        for task in workflow.research_tasks:
            for ev_ref in task.evidence_references:
                provenance_references.append(ev_ref_to_str(ev_ref))
        # Deduplicate
        seen = set()
        unique_provenance = []
        for ref in provenance_references:
            if ref not in seen:
                seen.add(ref)
                unique_provenance.append(ref)
        provenance_references = unique_provenance
        
        return ResearcherBrief(
            program_id=program_id,
            program_name=program_name,
            recommendation_summary=recommendation_summary,
            analysis_summary=analysis_summary,
            information_gaps=information_gaps,
            workflow_state=workflow_state,
            pending_human_decisions=pending_human_decisions,
            approved_tasks=approved_tasks,
            evidence_summary=evidence_summary,
            restrictions=restrictions,
            provenance_references=provenance_references
        )