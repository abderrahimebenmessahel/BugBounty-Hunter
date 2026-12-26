"""Research planning and evidence/provenance layer for BugBounty-Hunter.

This layer provides deterministic research task generation based on
Program, Recommendation, and AnalysisResult/ScopeIntelligenceAnalyst output.
It does not perform reconnaissance, scanning, or exploitation - only creates
structured research proposals for human review.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from models.program import Program, ProgramStatus
from models.scope import ScopeAsset, AssetType, ScopeRestriction
from agent.analyst import AnalysisResult


class ResearchTaskCategory(str, Enum):
    """Categories of research tasks that can be generated."""
    WEB_SCOPE_REVIEW = "web_scope_review"
    API_SCOPE_REVIEW = "api_scope_review"
    AUTHENTICATION_REVIEW = "authentication_review"
    SCOPE_RESTRICTIONS_REVIEW = "scope_restrictions_review"
    MISSING_PROGRAM_INFORMATION = "missing_program_information"
    REWARD_CONDITIONS_REVIEW = "reward_conditions_review"
    INFORMATION_GAP_INVESTIGATION = "information_gap_investigation"
    OBSERVATION_VALIDATION = "observation_validation"


class ResearchTaskPriority(str, Enum):
    """Priority levels for research tasks."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ResearchTaskStatus(str, Enum):
    """Status of research tasks - all require human review before execution."""
    PROPOSED = "proposed"  # Awaiting human review
    APPROVED = "approved"  # Human approved for execution
    REJECTED = "rejected"  # Human rejected
    IN_PROGRESS = "in_progress"  # Being worked on (human)
    COMPLETED = "completed"  # Finished (human)
    CANCELLED = "cancelled"  # Cancelled (human)


class EvidenceType(str, Enum):
    """Types of evidence/provenance for research tasks."""
    SOURCE_FACT = "source_fact"  # Direct fact from source data
    DERIVED_OBSERVATION = "derived_observation"  # Analyst conclusion
    INFORMATION_GAP = "information_gap"  # Missing information identified
    RESTRICTION = "restriction"  # Identified limitation/boundary


@dataclass(frozen=True)
class EvidenceReference:
    """Reference to the source evidence for a research task."""
    evidence_type: EvidenceType
    source_field: str  # e.g., "facts", "observations", "information_gaps"
    source_value: str  # The actual value or excerpt
    program_id: str
    analyst_type: Optional[str] = None  # Which analyst provided this (if applicable)
    parameter_name: Optional[str] = None  # Parameter name when source_field="parameter"
    
    def to_dict(self) -> dict:
        d = {
            "evidence_type": self.evidence_type.value,
            "source_field": self.source_field,
            "source_value": self.source_value,
            "program_id": self.program_id,
            "analyst_type": self.analyst_type,
        }
        if self.parameter_name is not None:
            d["parameter_name"] = self.parameter_name
        return d
    
    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceReference":
        required = ["evidence_type", "source_field", "source_value", "program_id"]
        for field in required:
            if field not in data:
                raise ValueError(f"EvidenceReference missing required field: {field}")
        
        try:
            evidence_type = EvidenceType(data["evidence_type"])
        except ValueError:
            raise ValueError(f"Invalid EvidenceType: {data['evidence_type']}")
        
        return cls(
            evidence_type=evidence_type,
            source_field=data["source_field"],
            source_value=data["source_value"],
            program_id=data["program_id"],
            analyst_type=data.get("analyst_type"),
            parameter_name=data.get("parameter_name"),
        )


@dataclass(frozen=True)
class ResearchTask:
    """A proposed research task requiring human review before execution.
    
    This represents a PROPOSAL only - never an authorization to execute.
    All tasks must be reviewed and approved by a human before any action is taken.
    """
    task_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    program_id: str = ""
    title: str = ""
    description: str = ""
    category: ResearchTaskCategory = ResearchTaskCategory.OBSERVATION_VALIDATION
    priority: ResearchTaskPriority = ResearchTaskPriority.MEDIUM
    rationale: str = ""
    prerequisites: List[str] = field(default_factory=list)
    restrictions: List[str] = field(default_factory=list)
    status: ResearchTaskStatus = ResearchTaskStatus.PROPOSED
    evidence_references: List[EvidenceReference] = field(default_factory=list)
    # Store as string to avoid circular import, converted in __post_init__
    operation_category: str = "local_validation"
    
    def __post_init__(self):
        # Ensure all tasks start in PROPOSED state requiring human review
        object.__setattr__(self, 'status', ResearchTaskStatus.PROPOSED)
        # Convert operation_category string to enum
        from agent.controlled_execution import ControlledOperationCategory
        if isinstance(self.operation_category, str):
            object.__setattr__(self, 'operation_category', ControlledOperationCategory(self.operation_category))
        
    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "program_id": self.program_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "priority": self.priority.value,
            "rationale": self.rationale,
            "prerequisites": self.prerequisites,
            "restrictions": self.restrictions,
            "status": self.status.value,
            "evidence_references": [ref.to_dict() for ref in self.evidence_references],
            "operation_category": self.operation_category.value,
        }
        
    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
        
    @classmethod
    def from_dict(cls, data: dict) -> 'ResearchTask':
        # Convert enum strings back to enums
        if 'category' in data and isinstance(data['category'], str):
            data['category'] = ResearchTaskCategory(data['category'])
        if 'priority' in data and isinstance(data['priority'], str):
            data['priority'] = ResearchTaskPriority(data['priority'])
        if 'status' in data and isinstance(data['status'], str):
            data['status'] = ResearchTaskStatus(data['status'])
        # operation_category is handled in __post_init__ (stored as string)
        if 'evidence_references' in data:
            refs = []
            for ref_data in data['evidence_references']:
                if 'evidence_type' in ref_data and isinstance(ref_data['evidence_type'], str):
                    ref_data['evidence_type'] = EvidenceType(ref_data['evidence_type'])
                refs.append(EvidenceReference(**ref_data))
            data['evidence_references'] = refs
        return cls(**data)


class ResearchPlanner:
    """Deterministic research planner that creates research tasks from analysis data.
    
    The planner:
    1. Uses only supplied information (Program, Recommendation, AnalysisResult)
    2. Never invents assets, endpoints, or technologies
    3. Never assumes authorization
    4. Preserves explicit restrictions
    5. Is deterministic (same input = same output)
    6. Produces stable ordering
    7. Is explainable through rationale/provenance
    8. Never mutates source objects
    """
    
    def __init__(self):
        pass
        
    def plan_research_tasks(
        self,
        program: Program,
        recommendation: Optional['Recommendation'] = None,
        analysis_result: Optional[AnalysisResult] = None
    ) -> List[ResearchTask]:
        """Plan research tasks based on available data.
        
        Args:
            program: The bug bounty program to plan research for
            recommendation: Optional recommendation from deterministic core
            analysis_result: Optional analysis result from AI analyst
            
        Returns:
            Ordered list of ResearchTask objects (deterministic ordering)
        """
        tasks = []
        
        # Generate tasks based on program data
        tasks.extend(self._plan_program_based_tasks(program))
        
        # Generate tasks based on scope data
        if program.scope:
            tasks.extend(self._plan_scope_based_tasks(program, program.scope))
            
        # Generate tasks based on analysis result
        if analysis_result:
            tasks.extend(self._plan_analysis_based_tasks(program, analysis_result))
            
        # Generate tasks based on recommendation (if useful for context)
        if recommendation:
            tasks.extend(self._plan_recommendation_based_tasks(program, recommendation))
            
        # Sort tasks deterministically by priority, category, and title
        return self._sort_tasks_deterministically(tasks)
        
    def _plan_program_based_tasks(self, program: Program) -> List[ResearchTask]:
        """Generate research tasks based on basic program information."""
        tasks = []
        
        # Check for missing basic program information
        if not program.name or program.name.strip() == "":
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Review Basic Program Information",
                description="Program name is missing or empty - verify basic program details",
                category=ResearchTaskCategory.MISSING_PROGRAM_INFORMATION,
                priority=ResearchTaskPriority.HIGH,
                rationale="Program name is required for proper identification and tracking",
                prerequisites=["Access to program management interface"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.INFORMATION_GAP,
                        source_field="name",
                        source_value=program.name or "(empty)",
                        program_id=program.program_id
                    )
                ]
            ))
            
        # Check program status
        if program.status == ProgramStatus.PAUSED:
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Review Paused Program Status",
                description="Program is currently paused - verify if testing is permitted",
                category=ResearchTaskCategory.MISSING_PROGRAM_INFORMATION,
                priority=ResearchTaskPriority.MEDIUM,
                rationale="Paused programs may have restricted testing permissions",
                prerequisites=["Review program status and any pause documentation"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.SOURCE_FACT,
                        source_field="status",
                        source_value=program.status.value,
                        program_id=program.program_id
                    )
                ]
            ))
            
        return tasks
        
    def _plan_scope_based_tasks(
        self, 
        program: Program, 
        scope: Scope
    ) -> List[ResearchTask]:
        """Generate research tasks based on scope information."""
        tasks = []
        
        # Check for empty scope
        if not scope.in_scope and not scope.out_of_scope:
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Define Scope Assets",
                description="No scope assets defined - need to identify what is in scope for testing",
                category=ResearchTaskCategory.MISSING_PROGRAM_INFORMATION,
                priority=ResearchTaskPriority.CRITICAL,
                rationale="Testing cannot proceed without defined scope assets",
                prerequisites=["Obtain scope definition from program administrator"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.INFORMATION_GAP,
                        source_field="scope.in_scope and scope.out_of_scope",
                        source_value="Both empty",
                        program_id=program.program_id
                    )
                ]
            ))
            return tasks  # Can't do much else without scope
            
        # Web scope tasks
        web_assets = [
            asset for asset in scope.in_scope 
            if asset.asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.URL, AssetType.PATH)
        ]
        if web_assets:
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Review Declared Web Scope",
                description=f"Review {len(web_assets)} web assets for security testing",
                category=ResearchTaskCategory.WEB_SCOPE_REVIEW,
                priority=ResearchTaskPriority.HIGH,
                rationale="Web assets require testing for common web vulnerabilities",
                prerequisites=["Verify asset ownership and accessibility"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.SOURCE_FACT,
                        source_field="scope.in_scope",
                        source_value=f"{len(web_assets)} web assets: {', '.join(a.value for a in web_assets[:5])}{'...' if len(web_assets) > 5 else ''}",
                        program_id=program.program_id
                    )
                ]
            ))
            
        # API scope tasks
        api_assets = [
            asset for asset in scope.in_scope 
            if asset.asset_type == AssetType.API_ENDPOINT
        ]
        if api_assets:
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Review Declared API Scope",
                description=f"Review {len(api_assets)} API endpoints for security testing",
                category=ResearchTaskCategory.API_SCOPE_REVIEW,
                priority=ResearchTaskPriority.HIGH,
                rationale="API endpoints require testing for authentication, authorization, and input validation issues",
                prerequisites=["Review API documentation and authentication methods"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.SOURCE_FACT,
                        source_field="scope.in_scope",
                        source_value=f"{len(api_assets)} API endpoints: {', '.join(a.value for a in api_assets[:5])}{'...' if len(api_assets) > 5 else ''}",
                        program_id=program.program_id
                    )
                ]
            ))
            
        # Scope restrictions tasks
        if scope.restrictions:
            restriction_values = [r.value for r in scope.restrictions]
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Review Scope Restrictions",
                description=f"Review {len(scope.restrictions)} scope restrictions that limit testing",
                category=ResearchTaskCategory.SCOPE_RESTRICTIONS_REVIEW,
                priority=ResearchTaskPriority.HIGH,
                rationale="Scope restrictions define what testing techniques are prohibited",
                prerequisites=["Understand technical implications of each restriction"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.RESTRICTION,
                        source_field="scope.restrictions",
                        source_value=f"{len(scope.restrictions)} restrictions: {', '.join(restriction_values)}",
                        program_id=program.program_id
                    )
                ]
            ))
            
        # Out-of-scope assets review (for awareness)
        if scope.out_of_scope:
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Review Out-of-Scope Assets",
                description=f"Review {len(scope.out_of_scope)} explicitly out-of-scope assets for boundary awareness",
                category=ResearchTaskCategory.SCOPE_RESTRICTIONS_REVIEW,
                priority=ResearchTaskPriority.MEDIUM,
                rationale="Knowing what is out-of-scope helps prevent accidental testing of unauthorized assets",
                prerequisites=["Verify these assets are truly inaccessible from in-scope components"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.SOURCE_FACT,
                        source_field="scope.out_of_scope",
                        source_value=f"{len(scope.out_of_scope)} out-of-scope assets",
                        program_id=program.program_id
                    )
                ]
            ))
            
        # Testing limitations
        if scope.testing_limitations:
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Review Testing Limitations",
                description=f"Review {len(scope.testing_limitations)} testing limitations",
                category=ResearchTaskCategory.SCOPE_RESTRICTIONS_REVIEW,
                priority=ResearchTaskPriority.MEDIUM,
                rationale="Testing limitations define how security testing can be conducted",
                prerequisites=["Understand approved tools and timing constraints"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.RESTRICTION,
                        source_field="scope.testing_limitations",
                        source_value=f"{len(scope.testing_limitations)} limitations",
                        program_id=program.program_id
                    )
                ]
            ))
            
        return tasks
        
    def _plan_analysis_based_tasks(
        self, 
        program: Program, 
        analysis_result: AnalysisResult
    ) -> List[ResearchTask]:
        """Generate research tasks based on analysis result."""
        tasks = []
        
        # Information gaps from analysis
        if analysis_result.information_gaps and analysis_result.information_gaps.strip():
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Investigate Information Gaps",
                description=f"Address identified information gaps: {analysis_result.information_gaps[:100]}...",
                category=ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION,
                priority=ResearchTaskPriority.MEDIUM,
                rationale="Information gaps represent missing knowledge needed for comprehensive testing",
                prerequisites=["Identify reliable sources for missing information"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.INFORMATION_GAP,
                        source_field="information_gaps",
                        source_value=analysis_result.information_gaps,
                        program_id=program.program_id,
                        analyst_type=analysis_result.analyst_type
                    )
                ]
            ))
            
        # Observations from analysis (for validation)
        if analysis_result.observations and analysis_result.observations.strip():
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Validate Analyst Observations",
                description=f"Validate analyst observations: {analysis_result.observations[:100]}...",
                category=ResearchTaskCategory.OBSERVATION_VALIDATION,
                priority=ResearchTaskPriority.MEDIUM,
                rationale="Analyst observations should be validated against actual program characteristics",
                prerequisites=["Review source data that led to these observations"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.DERIVED_OBSERVATION,
                        source_field="observations",
                        source_value=analysis_result.observations,
                        program_id=program.program_id,
                        analyst_type=analysis_result.analyst_type
                    )
                ]
            ))
            
        # Areas of interest from analysis
        if analysis_result.areas_of_interest and analysis_result.areas_of_interest.strip():
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="Investigate Areas of Interest",
                description=f"Investigate areas of interest: {analysis_result.areas_of_interest[:100]}...",
                category=ResearchTaskCategory.OBSERVATION_VALIDATION,  # Could also be its own category
                priority=ResearchTaskPriority.LOW,
                rationale="Areas of interest indicate where focused testing may be most valuable",
                prerequisites=["Understand the context behind each area of interest"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.DERIVED_OBSERVATION,
                        source_field="areas_of_interest",
                        source_value=analysis_result.areas_of_interest,
                        program_id=program.program_id,
                        analyst_type=analysis_result.analyst_type
                    )
                ]
            ))
            
        return tasks
        
    def _plan_recommendation_based_tasks(
        self, 
        program: Program, 
        recommendation: 'Recommendation'
    ) -> List[ResearchTask]:
        """Generate research tasks based on recommendation (contextual)."""
        tasks = []
        
        # High-scoring programs might warrant more thorough research
        if recommendation.score >= 80:  # High opportunity score
            tasks.append(ResearchTask(
                program_id=program.program_id,
                title="High Opportunity Program Research Planning",
                description=f"Program has high opportunity score ({recommendation.score:.1f}) - consider comprehensive research planning",
                category=ResearchTaskCategory.OBSERVATION_VALIDATION,
                priority=ResearchTaskPriority.LOW,
                rationale="High opportunity programs may benefit from more thorough research planning",
                prerequisites=["Review all available program and scope information"],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.DERIVED_OBSERVATION,
                        source_field="recommendation.score",
                        source_value=str(recommendation.score),
                        program_id=program.program_id
                    )
                ]
            ))
            
        return tasks
        
    def _sort_tasks_deterministically(self, tasks: List[ResearchTask]) -> List[ResearchTask]:
        """Sort tasks deterministically by priority, category, and title."""
        # Define priority order for sorting (critical first)
        priority_order = {
            ResearchTaskPriority.CRITICAL: 0,
            ResearchTaskPriority.HIGH: 1,
            ResearchTaskPriority.MEDIUM: 2,
            ResearchTaskPriority.LOW: 3
        }
        
        # Define category order for sorting
        category_order = {
            ResearchTaskCategory.WEB_SCOPE_REVIEW: 0,
            ResearchTaskCategory.API_SCOPE_REVIEW: 1,
            ResearchTaskCategory.AUTHENTICATION_REVIEW: 2,
            ResearchTaskCategory.SCOPE_RESTRICTIONS_REVIEW: 3,
            ResearchTaskCategory.MISSING_PROGRAM_INFORMATION: 4,
            ResearchTaskCategory.REWARD_CONDITIONS_REVIEW: 5,
            ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION: 6,
            ResearchTaskCategory.OBSERVATION_VALIDATION: 7
        }
        
        return sorted(
            tasks,
            key=lambda t: (
                priority_order[t.priority],
                category_order[t.category],
                t.title,
                t.program_id  # Tie breaker
            )
        )