"""Research workflow orchestration for BugBounty-Hunter V4.3.

This layer orchestrates the end-to-end research workflow by tracking state
transitions through the existing architecture components while preserving
all security boundaries and provenance.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from typing import List, Optional, Dict, Any
import uuid
import json
import sys
import hashlib

from agent.research_planning import (
    ResearchPlanner,
    ResearchTask,
    EvidenceReference,
    ResearchTaskCategory,
    ResearchTaskPriority,
    ResearchTaskStatus
)
from agent.analyst import AnalysisResult, Analyst, StubAnalyst, LLMAnalyst, ScopeIntelligenceAnalyst
from agent.providers import ProviderBase, StubProvider, MockAnalysisProvider, NemotronProvider, NvidiaBuildProvider
from agent.approval_gate import (
    AuthorizationGate,
    BoundedResearchPlan,
    ResearchTaskDecision,
    AuthorizationDecision,
    DecisionType
)
from agent.controlled_execution import (
    ControlledExecutionGate,
    ControlledResearchRequest,
    ControlledOperationCategory,
    ExecutionValidationResult
)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor,
    EvidenceResult,
    EvidenceResultStatus,
    StructuredBodyObservations,
)
from agent.post_transport_response_interpretation import (
    PostTransportResponseInterpretation,
    evidence_lines_digest,
    provenance_reference_from_token,
)
from agent.evidence_intelligence import EvidenceInsight, create_evidence_insight
from agent.strategy_task_translation import StrategyTaskTranslator
from agent.http_head_adapter import HttpHeadEvidenceAdapter
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.parameter_discovery_adapter import ParameterDiscoveryAdapter
from agent.evidence_body_extractor import EvidenceBodyExtractor, extract_body_evidence_for_parameter_discovery
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_knowledge import ReasoningInsight, ReasoningType
from agent.research_strategy import ResearchStrategy, ResearchStrategyIntelligence
from agent.security_test_case import SecurityTestCase, SecurityTestGenerator, TestCaseValidationStatus
from agent.vulnerability_assessment import VulnerabilityAssessment, VulnerabilityAssessmentStatus, assess_vulnerabilities
from agent.parameter_artifact import ParameterDiscoveryResult
from agent.ai_proposal import (
    NextTestProposal,
    NextTestProposalValidator,
    NextTestProposalStatus,
    proposal_to_security_test_case,
)
from agent.evidence_reasoning_analyst import EvidenceReasoningAnalyst, create_evidence_reasoning_analyst, EvidenceReasoningResult
from models.program import Program
from models.scope import AssetType
from recommendation import ProgramRecommender, Recommendation
# ProvenanceToken, PROVENANCE_TOKEN_FACTORY, ProvenanceClassification imported locally to avoid circular import
# from ingestion.transport import ProvenanceToken, PROVENANCE_TOKEN_FACTORY, ProvenanceClassification


class WorkflowState(str, Enum):
    """States of the research workflow orchestration."""
    CREATED = "created"                # Initial state, program received
    ANALYZED = "analyzed"              # Analysis completed
    PLANNED = "planned"                # Research tasks planned
    AWAITING_APPROVAL = "awaiting_approval"  # Waiting for human review
    APPROVED = "approved"              # Human approved, waiting for authorization
    BLOCKED = "blocked"                # Blocked at approval or authorization gate
    EXECUTING = "executing"            # Controlled execution in progress
    EXECUTION_FAILED = "execution_failed"  # Terminal: no durable evidence result
    EVIDENCE_COLLECTED = "evidence_collected"  # Evidence collection completed
    ASSESSED = "assessed"              # Vulnerability assessment completed
    COMPLETED = "completed"            # Workflow finished with insight generated


@dataclass(frozen=True)
class ResearchWorkflow:
    """Immutable research workflow tracking the end-to-end research process.
    
    This tracks the progression through the Bug Bounty hunter architecture:
    Program → Recommendation → Analysis → Research Planning → 
    Human Approval → Authorization → Controlled Execution → Evidence → Insight
    → Intelligence (V5.0-V5.8) → Strategy (V5.8) → Translation (V5.9) → Task
    → RE-PLANNING (V5.10) → ...
    
    All fields are immutable to preserve provenance and ensure deterministic behavior.
    """
    # Core identifiers
    workflow_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    program_id: str = ""
    
    # Workflow state
    state: WorkflowState = WorkflowState.CREATED
    
    # Input objects (immutable references)
    program: Optional[Program] = None
    recommendation: Optional[Recommendation] = None
    analysis_result: Optional[AnalysisResult] = None
    
    # Planning artifacts
    research_tasks: List[ResearchTask] = field(default_factory=list)
    
    # Intelligence artifacts (V5.0-V5.8)
    hypotheses: List[VulnerabilityHypothesis] = field(default_factory=list)
    evidence_insights: List[EvidenceInsight] = field(default_factory=list)
    reasoning_insights: List[ReasoningInsight] = field(default_factory=list)
    strategies: List[ResearchStrategy] = field(default_factory=list)
    
    # Approval and authorization artifacts
    task_decision: Optional[ResearchTaskDecision] = None
    bounded_research_plan: Optional[BoundedResearchPlan] = None
    
    # Execution artifacts
    controlled_research_request: Optional[ControlledResearchRequest] = None
    evidence_result: Optional[EvidenceResult] = None
    
    # Output artifacts
    evidence_insight: Optional[EvidenceInsight] = None
    security_test_cases: List[SecurityTestCase] = field(default_factory=list)
    
    # V6.1: Per-test-case execution results (mapped by test_case_id)
    test_case_evidence_results: Dict[str, EvidenceResult] = field(default_factory=dict)
    
    # V6.2: Per-hypothesis vulnerability assessments (mapped by hypothesis_id)
    vulnerability_assessments: Dict[str, VulnerabilityAssessment] = field(default_factory=dict)
    
    # V6.5 Phase 1: Parameter discovery results (mapped by evidence_result_id)
    parameter_discovery_results: Dict[str, "ParameterDiscoveryResult"] = field(default_factory=dict)
    
    # Provenance tracking
    execution_history: List[str] = field(default_factory=list)
    
    # Error tracking (for blocked/failed states)
    error_rationale: str = ""
    
    # V5.10: Track which evidence insights have been processed for re-planning
    # Prevents duplicate candidate generation from same evidence
    processed_evidence_insight_ids: List[str] = field(default_factory=list)
    
    # V6.5 Phase 4: AI-generated next test proposal
    next_test_proposal: Optional["NextTestProposal"] = None
    
    # V6.5 Phase 4.5: Loop control for AI reasoning feedback
    ai_reasoning_iteration: int = 0
    max_ai_reasoning_iterations: int = 5
    
    # V6.5 Phase 4.5: Per-test-case human approval decisions
    # Maps test_case_id -> ResearchTaskDecision for that specific test case
    test_case_decisions: Dict[str, ResearchTaskDecision] = field(default_factory=dict)
    
    # V6.5 Phase 15E.3: Provenance token from ingestion transport
    provenance_token: Optional["ProvenanceToken"] = None
    
    # Phase 15D.4: Bootstrap evidence references from HTTP_GET_EVIDENCE_CHECK
    # Stores EvidenceReference objects with source_field="http_body" extracted from
    # EvidenceResult.evidence_collected body preview for ParameterDiscoveryAdapter consumption
    bootstrap_evidence_references: List[EvidenceReference] = field(default_factory=list)

    # Phase 61B: bounded, value-free JSON body structure.  It is persisted
    # only after explicit retention; it never contains a raw response body.
    structured_body_observations: List[StructuredBodyObservations] = field(default_factory=list)

    # Phase 63D: immutable, offline audit interpretations of already-recorded
    # transport evidence.  They cannot change evidence, authorization, or state.
    post_transport_interpretations: tuple[PostTransportResponseInterpretation, ...] = ()

    # Grand Integration: the evidence-bound research derivation produced through
    # the application-level boundary.  It records unmet evidence needs only and
    # never authorizes anything; None until the boundary is explicitly invoked.
    evidence_bound_research: Optional[Dict[str, Any]] = None
    
    def __post_init__(self):
        # Ensure program_id is set if program is provided
        if self.program and not self.program_id:
            object.__setattr__(self, 'program_id', self.program.program_id)
        if isinstance(self.post_transport_interpretations, (str, bytes)):
            raise ValueError("post-transport interpretations must be a collection")
        try:
            interpretations = tuple(self.post_transport_interpretations)
        except TypeError:
            raise ValueError("post-transport interpretations must be a collection") from None
        if not all(isinstance(item, PostTransportResponseInterpretation)
                   for item in interpretations):
            raise ValueError("invalid post-transport interpretation")
        # Detach from a caller-owned list before validating any record.  Future
        # append/item-assignment attempts are impossible on the stored tuple.
        object.__setattr__(self, 'post_transport_interpretations', interpretations)
        for interpretation in interpretations:
            self._validate_post_transport_interpretation(interpretation)
        
        # Validate state transitions are possible (basic validation)
        # More detailed validation happens in transition methods
    
    def to_dict(self) -> dict:
        """Return a dictionary representation of the workflow."""
        # Local import to avoid circular import
        from ingestion.transport import ProvenanceToken
        return {
            "workflow_id": self.workflow_id,
            "program_id": self.program_id,
            "state": self.state.value,
            "program": self.program.to_dict() if self.program else None,
            "recommendation": self.recommendation.to_dict() if self.recommendation else None,
            "analysis_result": self.analysis_result.to_dict() if self.analysis_result else None,
            "research_tasks": [task.to_dict() for task in self.research_tasks],
            "hypotheses": [h.to_dict() for h in self.hypotheses] if hasattr(self, 'hypotheses') else [],
            "evidence_insights": [ei.to_dict() for ei in self.evidence_insights] if hasattr(self, 'evidence_insights') else [],
            "reasoning_insights": [ri.to_dict() for ri in self.reasoning_insights] if hasattr(self, 'reasoning_insights') else [],
            "strategies": [s.to_dict() for s in self.strategies] if hasattr(self, 'strategies') else [],
            "task_decision": self.task_decision.to_dict() if self.task_decision else None,
            "bounded_research_plan": self.bounded_research_plan.to_dict() if self.bounded_research_plan else None,
            "controlled_research_request": self.controlled_research_request.to_dict() if self.controlled_research_request else None,
            "evidence_result": self.evidence_result.to_dict() if self.evidence_result else None,
            "evidence_insight": self.evidence_insight.to_dict() if self.evidence_insight else None,
            "security_test_cases": [tc.to_dict() for tc in self.security_test_cases] if hasattr(self, 'security_test_cases') else [],
            "test_case_evidence_results": {k: v.to_dict() for k, v in self.test_case_evidence_results.items()} if hasattr(self, 'test_case_evidence_results') else {},
            "vulnerability_assessments": {k: v.to_dict() for k, v in self.vulnerability_assessments.items()} if hasattr(self, 'vulnerability_assessments') else {},
            "parameter_discovery_results": {k: v.to_dict() for k, v in self.parameter_discovery_results.items()} if hasattr(self, 'parameter_discovery_results') else {},
            "bootstrap_evidence_references": [ref.to_dict() for ref in self.bootstrap_evidence_references] if hasattr(self, 'bootstrap_evidence_references') else [],
            "structured_body_observations": [item.to_dict() for item in self.structured_body_observations],
            "post_transport_interpretations": [item.to_dict() for item in self.post_transport_interpretations],
            "evidence_bound_research": self.evidence_bound_research,
            "execution_history": self.execution_history.copy(),
            "error_rationale": self.error_rationale,
            "processed_evidence_insight_ids": self.processed_evidence_insight_ids.copy(),
            "next_test_proposal": self.next_test_proposal.to_dict() if self.next_test_proposal else None,
            "ai_reasoning_iteration": self.ai_reasoning_iteration,
            "max_ai_reasoning_iterations": self.max_ai_reasoning_iterations,
            "test_case_decisions": {k: v.to_dict() for k, v in self.test_case_decisions.items()},
            "provenance_token": {
                "transport_type": self.provenance_token.transport_type,
                "classification": self.provenance_token.classification.value,
                "timestamp": self.provenance_token.timestamp,
                "request_id": self.provenance_token.request_id,
            } if self.provenance_token else None,
        }
    
    def to_json(self) -> str:
        """Return JSON representation of the workflow."""
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> ResearchWorkflow:
        """Reconstruct a ResearchWorkflow from its dictionary representation.
        
        This method performs complete reconstruction of all nested objects using
        their existing from_dict methods where available, and manual reconstruction
        for types without from_dict. Fail-closed behavior: any malformed or 
        structurally invalid data raises ValueError.
        
        Args:
            data: Dictionary representation from ResearchWorkflow.to_dict()
            
        Returns:
            Fully reconstructed ResearchWorkflow instance
            
        Raises:
            ValueError: If data is malformed, missing required fields, or contains
                       invalid nested objects
        """
        if not isinstance(data, dict):
            raise ValueError("Workflow data must be a dictionary")
        
        # Required fields
        workflow_id = data.get("workflow_id")
        if not workflow_id or not isinstance(workflow_id, str):
            raise ValueError("Missing or invalid workflow_id")
        
        program_id = data.get("program_id", "")
        if not program_id or not isinstance(program_id, str):
            raise ValueError("Missing or invalid program_id")
        
        # State enum
        state_str = data.get("state")
        if not state_str or not isinstance(state_str, str):
            raise ValueError("Missing or invalid state")
        try:
            state = WorkflowState(state_str)
        except ValueError:
            raise ValueError(f"Invalid workflow state: {state_str}")
        
        # Optional nested objects - reconstruct using their from_dict methods
        program = None
        if data.get("program") is not None:
            try:
                program = Program.from_dict(data["program"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct program: {e}")
        
        recommendation = None
        if data.get("recommendation") is not None:
            try:
                recommendation = cls._reconstruct_recommendation(data["recommendation"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct recommendation: {e}")
        
        analysis_result = None
        if data.get("analysis_result") is not None:
            try:
                analysis_result = cls._reconstruct_analysis_result(data["analysis_result"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct analysis_result: {e}")
        
        # Research tasks - use existing from_dict
        research_tasks = []
        for task_data in data.get("research_tasks", []):
            try:
                research_tasks.append(ResearchTask.from_dict(task_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct research task: {e}")
        
        # Intelligence artifacts - manual reconstruction
        hypotheses = []
        for hyp_data in data.get("hypotheses", []):
            try:
                hypotheses.append(cls._reconstruct_vulnerability_hypothesis(hyp_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct vulnerability hypothesis: {e}")
        
        evidence_insights = []
        for ei_data in data.get("evidence_insights", []):
            try:
                evidence_insights.append(cls._reconstruct_evidence_insight(ei_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct evidence insight: {e}")
        
        reasoning_insights = []
        for ri_data in data.get("reasoning_insights", []):
            try:
                reasoning_insights.append(cls._reconstruct_reasoning_insight(ri_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct reasoning insight: {e}")
        
        strategies = []
        for strat_data in data.get("strategies", []):
            try:
                strategies.append(cls._reconstruct_research_strategy(strat_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct research strategy: {e}")
        
        # Approval and authorization artifacts
        task_decision = None
        if data.get("task_decision") is not None:
            try:
                task_decision = cls._reconstruct_research_task_decision(data["task_decision"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct task decision: {e}")
        
        bounded_research_plan = None
        if data.get("bounded_research_plan") is not None:
            try:
                bounded_research_plan = cls._reconstruct_bounded_research_plan(data["bounded_research_plan"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct bounded research plan: {e}")
        
        # Execution artifacts
        controlled_research_request = None
        if data.get("controlled_research_request") is not None:
            try:
                controlled_research_request = cls._reconstruct_controlled_research_request(data["controlled_research_request"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct controlled research request: {e}")
        
        evidence_result = None
        if data.get("evidence_result") is not None:
            try:
                evidence_result = cls._reconstruct_evidence_result(data["evidence_result"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct evidence result: {e}")
        
        evidence_insight = None
        if data.get("evidence_insight") is not None:
            try:
                evidence_insight = cls._reconstruct_evidence_insight(data["evidence_insight"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct evidence insight: {e}")
        
        # Reconstruct security test cases (V6.0)
        security_test_cases = []
        for tc_data in data.get("security_test_cases", []):
            try:
                security_test_cases.append(cls._reconstruct_security_test_case(tc_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct security test case: {e}")
        
        # Reconstruct per-test-case evidence results (V6.1)
        test_case_evidence_results = {}
        for tc_id, er_data in data.get("test_case_evidence_results", {}).items():
            try:
                test_case_evidence_results[tc_id] = cls._reconstruct_evidence_result(er_data)
            except Exception as e:
                raise ValueError(f"Failed to reconstruct test case evidence result for {tc_id}: {e}")
        
        # Reconstruct vulnerability assessments (V6.2)
        vulnerability_assessments = {}
        for hyp_id, va_data in data.get("vulnerability_assessments", {}).items():
            try:
                vulnerability_assessments[hyp_id] = VulnerabilityAssessment.from_dict(va_data)
            except Exception as e:
                raise ValueError(f"Failed to reconstruct vulnerability assessment for {hyp_id}: {e}")
        
        # Reconstruct parameter discovery results (V6.5 Phase 1)
        parameter_discovery_results = {}
        for pdr_id, pdr_data in data.get("parameter_discovery_results", {}).items():
            try:
                parameter_discovery_results[pdr_id] = cls._reconstruct_parameter_discovery_result(pdr_data)
            except Exception as e:
                raise ValueError(f"Failed to reconstruct parameter discovery result for {pdr_id}: {e}")
        
        # Phase 15D.4: Reconstruct bootstrap evidence references
        bootstrap_evidence_references = []
        for ref_data in data.get("bootstrap_evidence_references", []):
            try:
                bootstrap_evidence_references.append(EvidenceReference.from_dict(ref_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct bootstrap evidence reference: {e}")

        structured_body_observations = []
        for observation_data in data.get("structured_body_observations", []):
            try:
                observation = StructuredBodyObservations.from_dict(observation_data)
            except Exception as e:
                raise ValueError(f"Failed to reconstruct structured body observations: {e}")
            if observation.program_id != program_id:
                raise ValueError("structured body observation program mismatch")
            structured_body_observations.append(observation)

        post_transport_interpretations = []
        for interpretation_data in data.get("post_transport_interpretations", []):
            try:
                post_transport_interpretations.append(
                    PostTransportResponseInterpretation.from_dict(interpretation_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct post-transport interpretation: {e}")
        
        # Lists and simple fields
        execution_history = list(data.get("execution_history", [])) if data.get("execution_history") else []
        error_rationale = data.get("error_rationale", "") or ""
        processed_evidence_insight_ids = list(data.get("processed_evidence_insight_ids", [])) if data.get("processed_evidence_insight_ids") else []
        
        # V6.5 Phase 4: AI proposal persistence
        next_test_proposal = None
        if data.get("next_test_proposal") is not None:
            try:
                next_test_proposal = NextTestProposal.from_dict(data["next_test_proposal"])
            except Exception as e:
                raise ValueError(f"Failed to reconstruct next_test_proposal: {e}")
        
        # V6.5 Phase 4.5: Loop control
        ai_reasoning_iteration = data.get("ai_reasoning_iteration", 0)
        max_ai_reasoning_iterations = data.get("max_ai_reasoning_iterations", 5)
        
        # V6.5 Phase 4.5: Per-test-case approval decisions
        test_case_decisions = {}
        for tc_id, decision_data in data.get("test_case_decisions", {}).items():
            try:
                test_case_decisions[tc_id] = ResearchTaskDecision.from_dict(decision_data)
            except Exception as e:
                raise ValueError(f"Failed to reconstruct test_case_decision for {tc_id}: {e}")
        
        # V6.5 Phase 15E.3: Reconstruct provenance token using factory (fail-closed validation)
        provenance_token = None
        if data.get("provenance_token") is not None:
            try:
                token_data = data["provenance_token"]
                # Validate required fields are present
                if not isinstance(token_data, dict):
                    raise ValueError("provenance_token must be a dictionary")
                if "transport_type" not in token_data:
                    raise ValueError("provenance_token missing transport_type")
                if "classification" not in token_data:
                    raise ValueError("provenance_token missing classification")
                if "timestamp" not in token_data:
                    raise ValueError("provenance_token missing timestamp")
                
                # Local import to avoid circular import
                from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
                # Use factory to reconstruct with validation against registry
                # This will return token with UNKNOWN classification for unknown transports
                provenance_token = PROVENANCE_TOKEN_FACTORY.reconstruct(
                    transport_type=token_data["transport_type"],
                    classification=ProvenanceClassification(token_data["classification"]),
                    timestamp=token_data["timestamp"],
                    request_id=token_data.get("request_id"),
                )
            except Exception:
                # Any exception (malformed data) -> None token (fail-closed)
                provenance_token = None
        
        # Validate program_id consistency
        if program and program.program_id != program_id:
            raise ValueError(f"program_id mismatch: workflow={program_id}, program={program.program_id}")
        
        return cls(
            workflow_id=workflow_id,
            program_id=program_id,
            state=state,
            program=program,
            recommendation=recommendation,
            analysis_result=analysis_result,
            research_tasks=research_tasks,
            hypotheses=hypotheses,
            evidence_insights=evidence_insights,
            reasoning_insights=reasoning_insights,
            strategies=strategies,
            task_decision=task_decision,
            bounded_research_plan=bounded_research_plan,
            controlled_research_request=controlled_research_request,
            evidence_result=evidence_result,
            evidence_insight=evidence_insight,
            security_test_cases=security_test_cases,
            test_case_evidence_results=test_case_evidence_results,
            vulnerability_assessments=vulnerability_assessments,
            parameter_discovery_results=parameter_discovery_results,
            execution_history=execution_history,
            error_rationale=error_rationale,
            processed_evidence_insight_ids=processed_evidence_insight_ids,
            next_test_proposal=next_test_proposal,
            ai_reasoning_iteration=ai_reasoning_iteration,
            max_ai_reasoning_iterations=max_ai_reasoning_iterations,
            test_case_decisions=test_case_decisions,
            provenance_token=provenance_token,
            bootstrap_evidence_references=bootstrap_evidence_references,
            structured_body_observations=structured_body_observations,
            post_transport_interpretations=post_transport_interpretations,
            evidence_bound_research=data.get("evidence_bound_research"),
        )
    
    @classmethod
    def from_json(cls, json_str: str) -> ResearchWorkflow:
        """Reconstruct a ResearchWorkflow from its JSON representation."""
        try:
            data = json.loads(json_str)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON: {e}")
        return cls.from_dict(data)
    
    @staticmethod
    def _reconstruct_recommendation(data: dict) -> Recommendation:
        """Reconstruct Recommendation from dict (no existing from_dict)."""
        required = ["program_id", "score", "rank", "reasons"]
        for field in required:
            if field not in data:
                raise ValueError(f"Recommendation missing required field: {field}")
        return Recommendation(
            program_id=data["program_id"],
            score=float(data["score"]),
            rank=int(data["rank"]),
            reasons=list(data["reasons"]) if data["reasons"] else []
        )
    
    @staticmethod
    def _reconstruct_analysis_result(data: dict) -> AnalysisResult:
        """Reconstruct AnalysisResult from dict (no existing from_dict)."""
        required = ["program_id", "facts", "observations", "information_gaps", 
                   "restrictions", "areas_of_interest", "confidence", "evidence",
                   "analyst_type", "model"]
        for field in required:
            if field not in data:
                raise ValueError(f"AnalysisResult missing required field: {field}")
        return AnalysisResult(
            program_id=data["program_id"],
            facts=data["facts"],
            observations=data["observations"],
            information_gaps=data["information_gaps"],
            restrictions=data["restrictions"],
            areas_of_interest=data["areas_of_interest"],
            confidence=float(data["confidence"]),
            evidence=list(data["evidence"]) if data["evidence"] else [],
            analyst_type=data["analyst_type"],
            model=data["model"]
        )
    
    @staticmethod
    def _reconstruct_vulnerability_hypothesis(data: dict) -> VulnerabilityHypothesis:
        """Reconstruct VulnerabilityHypothesis from dict (no existing from_dict)."""
        required = ["hypothesis_id", "program_id", "category", "title", "description"]
        for field in required:
            if field not in data:
                raise ValueError(f"VulnerabilityHypothesis missing required field: {field}")
        
        # category is an enum
        try:
            from agent.vulnerability_intelligence import VulnerabilityCategory
            category = VulnerabilityCategory(data["category"])
        except ValueError:
            raise ValueError(f"Invalid VulnerabilityCategory: {data['category']}")
        
        # priority is an enum
        priority = PriorityLevel.LOW
        if "priority" in data and data["priority"]:
            try:
                priority = PriorityLevel(data["priority"])
            except ValueError:
                raise ValueError(f"Invalid PriorityLevel: {data['priority']}")
        
        return VulnerabilityHypothesis(
            hypothesis_id=data["hypothesis_id"],
            program_id=data["program_id"],
            category=category,
            title=data["title"],
            description=data["description"],
            candidate_references=list(data.get("candidate_references", [])),
            pattern_references=list(data.get("pattern_references", [])),
            correlated_finding_references=list(data.get("correlated_finding_references", [])),
            supporting_evidence=list(data.get("supporting_evidence", [])),
            rationale=data.get("rationale", ""),
            confidence=float(data.get("confidence", 0.0)),
            priority=priority,
            requires_verification=data.get("requires_verification", True),
            provenance_notes=data.get("provenance_notes", "")
        )
    
    @staticmethod
    def _reconstruct_evidence_insight(data: dict) -> EvidenceInsight:
        """Reconstruct EvidenceInsight from dict (no existing from_dict)."""
        required = ["program_id", "facts", "observations", "information_gaps", 
                   "restrictions", "evidence", "confidence"]
        for field in required:
            if field not in data:
                raise ValueError(f"EvidenceInsight missing required field: {field}")
        return EvidenceInsight(
            program_id=data["program_id"],
            facts=data["facts"],
            observations=data["observations"],
            information_gaps=data["information_gaps"],
            restrictions=data["restrictions"],
            evidence=list(data["evidence"]) if data["evidence"] else [],
            confidence=float(data["confidence"]),
            evidence_result_id=data.get("evidence_result_id"),
            test_case_id=data.get("test_case_id"),
            hypothesis_id=data.get("hypothesis_id"),
            parameter_id=data.get("parameter_id"),
            parameter_name=data.get("parameter_name"),
            parameter_location=data.get("parameter_location"),
            source_url=data.get("source_url"),
            operation_category=data.get("operation_category"),
            test_profile=data.get("test_profile"),
            observation_type=data.get("observation_type"),
            reflection_status=data.get("reflection_status"),
            reflection_context=data.get("reflection_context"),
            reflection_encoding=data.get("reflection_encoding"),
            marker=data.get("marker"),
            observation_confidence=data.get("observation_confidence"),
            assessment_status=data.get("assessment_status"),
            supporting_evidence=list(data.get("supporting_evidence", [])) if data.get("supporting_evidence") else [],
            contradicting_evidence=list(data.get("contradicting_evidence", [])) if data.get("contradicting_evidence") else [],
            remaining_uncertainty=data.get("remaining_uncertainty"),
            provenance=data.get("provenance"),
            extracted_metadata=dict(data.get("extracted_metadata", {})) if data.get("extracted_metadata") else {},
        )
    
    @staticmethod
    def _reconstruct_reasoning_insight(data: dict) -> ReasoningInsight:
        """Reconstruct ReasoningInsight from dict (no existing from_dict)."""
        required = ["insight_id", "reasoning_type", "explanation"]
        for field in required:
            if field not in data:
                raise ValueError(f"ReasoningInsight missing required field: {field}")
        
        try:
            reasoning_type = ReasoningType(data["reasoning_type"])
        except ValueError:
            raise ValueError(f"Invalid ReasoningType: {data['reasoning_type']}")
        
        return ReasoningInsight(
            insight_id=data["insight_id"],
            reasoning_type=reasoning_type,
            explanation=data["explanation"],
            source_references=list(data.get("source_references", [])),
            supporting_indicators=list(data.get("supporting_indicators", [])),
            missing_information=list(data.get("missing_information", [])),
            confidence=float(data.get("confidence", 0.0)),
            requires_verification=data.get("requires_verification", True),
            provenance_notes=data.get("provenance_notes", "")
        )
    
    @staticmethod
    def _reconstruct_research_strategy(data: dict) -> ResearchStrategy:
        """Reconstruct ResearchStrategy from dict (no existing from_dict)."""
        required = ["strategy_id", "hypothesis_id", "program_id", "objective", 
                   "priority", "recommended_focus", "reasoning"]
        for field in required:
            if field not in data:
                raise ValueError(f"ResearchStrategy missing required field: {field}")
        
        try:
            priority = PriorityLevel(data["priority"])
        except ValueError:
            raise ValueError(f"Invalid PriorityLevel: {data['priority']}")
        
        return ResearchStrategy(
            strategy_id=data["strategy_id"],
            hypothesis_id=data["hypothesis_id"],
            program_id=data["program_id"],
            objective=data["objective"],
            priority=priority,
            recommended_focus=data["recommended_focus"],
            reasoning=data["reasoning"],
            required_observations=list(data.get("required_observations", [])),
            missing_information=list(data.get("missing_information", [])),
            supporting_references=list(data.get("supporting_references", [])),
            provenance_notes=data.get("provenance_notes", ""),
            requires_human_execution=data.get("requires_human_execution", True)
        )
    
    @staticmethod
    def _reconstruct_research_task_decision(data: dict) -> ResearchTaskDecision:
        """Reconstruct ResearchTaskDecision from dict (no existing from_dict)."""
        required = ["task_id", "decision", "reviewer"]
        for field in required:
            if field not in data:
                raise ValueError(f"ResearchTaskDecision missing required field: {field}")
        
        try:
            decision = DecisionType(data["decision"])
        except ValueError:
            raise ValueError(f"Invalid DecisionType: {data['decision']}")
        
        return ResearchTaskDecision(
            task_id=data["task_id"],
            decision=decision,
            reviewer=data["reviewer"],
            rationale=data.get("rationale", "")
        )
    
    @staticmethod
    def _reconstruct_bounded_research_plan(data: dict) -> BoundedResearchPlan:
        """Reconstruct BoundedResearchPlan from dict (no existing from_dict)."""
        # Local import to avoid circular import
        from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
        required = ["task_id", "program_id", "decision", "reviewer", "decision_rationale",
                   "authorization_decision", "authorization_rationale", "title", "description",
                   "category", "priority", "rationale"]
        for field in required:
            if field not in data:
                raise ValueError(f"BoundedResearchPlan missing required field: {field}")
        
        try:
            decision = DecisionType(data["decision"])
        except ValueError:
            raise ValueError(f"Invalid DecisionType: {data['decision']}")
        
        try:
            auth_decision = AuthorizationDecision(data["authorization_decision"])
        except ValueError:
            raise ValueError(f"Invalid AuthorizationDecision: {data['authorization_decision']}")
        
        # Reconstruct evidence references
        evidence_references = []
        for ref_data in data.get("evidence_references", []):
            try:
                evidence_references.append(EvidenceReference.from_dict(ref_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct evidence reference in bounded plan: {e}")
        
        # Reconstruct provenance token if present
        provenance_token = None
        if data.get("provenance_token") is not None:
            try:
                token_data = data["provenance_token"]
                provenance_token = PROVENANCE_TOKEN_FACTORY.reconstruct(
                    transport_type=token_data["transport_type"],
                    classification=ProvenanceClassification(token_data["classification"]),
                    timestamp=token_data["timestamp"],
                    request_id=token_data.get("request_id"),
                )
            except Exception as e:
                raise ValueError(f"Failed to reconstruct provenance_token in bounded plan: {e}")
        
        return BoundedResearchPlan(
            task_id=data["task_id"],
            program_id=data["program_id"],
            decision=decision,
            reviewer=data["reviewer"],
            decision_rationale=data["decision_rationale"],
            authorization_decision=auth_decision,
            authorization_rationale=data["authorization_rationale"],
            title=data["title"],
            description=data["description"],
            category=data["category"],
            priority=data["priority"],
            rationale=data["rationale"],
            operation_category=data.get("operation_category", ""),
            evidence_references=evidence_references,
            authorized_scope_summary=data.get("authorized_scope_summary", ""),
            applicable_restrictions=list(data.get("applicable_restrictions", [])),
            provenance_token=provenance_token,
        )
    
    @staticmethod
    def _reconstruct_controlled_research_request(data: dict) -> ControlledResearchRequest:
        """Reconstruct ControlledResearchRequest from dict (no existing from_dict)."""
        required = ["request_id", "bounded_plan_id", "program_id", "decision", "reviewer",
                   "decision_rationale", "authorization_decision", "authorization_rationale",
                   "title", "description", "category", "priority", "rationale",
                   "operation_category", "execution_rationale"]
        for field in required:
            if field not in data:
                raise ValueError(f"ControlledResearchRequest missing required field: {field}")
        
        try:
            decision = DecisionType(data["decision"])
        except ValueError:
            raise ValueError(f"Invalid DecisionType: {data['decision']}")
        
        try:
            auth_decision = AuthorizationDecision(data["authorization_decision"])
        except ValueError:
            raise ValueError(f"Invalid AuthorizationDecision: {data['authorization_decision']}")
        
        try:
            op_category = ControlledOperationCategory(data["operation_category"])
        except ValueError:
            raise ValueError(f"Invalid ControlledOperationCategory: {data['operation_category']}")
        
        # Reconstruct evidence references
        evidence_references = []
        for ref_data in data.get("evidence_references", []):
            try:
                evidence_references.append(EvidenceReference.from_dict(ref_data))
            except Exception as e:
                raise ValueError(f"Failed to reconstruct evidence reference in controlled request: {e}")
        
        # Reconstruct provenance token if present
        provenance_token = None
        token_data = data.get("provenance_token")
        if token_data:
            try:
                from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
                provenance_token = PROVENANCE_TOKEN_FACTORY.reconstruct(
                    transport_type=token_data["transport_type"],
                    classification=ProvenanceClassification(token_data["classification"]),
                    timestamp=token_data["timestamp"],
                    request_id=token_data.get("request_id"),
                )
            except Exception as e:
                raise ValueError(f"Failed to reconstruct provenance_token in controlled request: {e}")
        
        return ControlledResearchRequest(
            request_id=data["request_id"],
            bounded_plan_id=data["bounded_plan_id"],
            program_id=data["program_id"],
            decision=decision,
            reviewer=data["reviewer"],
            decision_rationale=data["decision_rationale"],
            authorization_decision=auth_decision,
            authorization_rationale=data["authorization_rationale"],
            title=data["title"],
            description=data["description"],
            category=data["category"],
            priority=data["priority"],
            rationale=data["rationale"],
            evidence_references=evidence_references,
            authorized_scope_summary=data.get("authorized_scope_summary", ""),
            applicable_restrictions=list(data.get("applicable_restrictions", [])),
            operation_category=op_category,
            execution_rationale=data["execution_rationale"],
            test_parameters=data.get("test_parameters", {}),
            provenance_token=provenance_token,
        )
    
    @staticmethod
    def _reconstruct_evidence_result(data: dict) -> EvidenceResult:
        """Reconstruct EvidenceResult from dict (no existing from_dict)."""
        required = ["result_id", "controlled_request_id", "bounded_plan_id", "program_id",
                   "operation_category", "execution_rationale", "status", "status_rationale"]
        for field in required:
            if field not in data:
                raise ValueError(f"EvidenceResult missing required field: {field}")
        
        try:
            op_category = ControlledOperationCategory(data["operation_category"])
        except ValueError:
            raise ValueError(f"Invalid ControlledOperationCategory: {data['operation_category']}")
        
        try:
            status = EvidenceResultStatus(data["status"])
        except ValueError:
            raise ValueError(f"Invalid EvidenceResultStatus: {data['status']}")

        provenance_token = None
        if data.get("provenance_token") is not None:
            try:
                token_data = data["provenance_token"]
                from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
                provenance_token = PROVENANCE_TOKEN_FACTORY.reconstruct(
                    transport_type=token_data["transport_type"],
                    classification=ProvenanceClassification(token_data["classification"]),
                    timestamp=token_data["timestamp"],
                    request_id=token_data["request_id"],
                )
            except Exception:
                provenance_token = None
        
        return EvidenceResult(
            result_id=data["result_id"],
            controlled_request_id=data["controlled_request_id"],
            bounded_plan_id=data["bounded_plan_id"],
            program_id=data["program_id"],
            operation_category=op_category,
            execution_rationale=data["execution_rationale"],
            status=status,
            status_rationale=data["status_rationale"],
            evidence_collected=list(data.get("evidence_collected", [])),
            decision=data.get("decision", ""),
            reviewer=data.get("reviewer", ""),
            decision_rationale=data.get("decision_rationale", ""),
            authorization_decision=data.get("authorization_decision", ""),
            authorization_rationale=data.get("authorization_rationale", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            category=data.get("category", ""),
            priority=data.get("priority", ""),
            rationale=data.get("rationale", ""),
            evidence_references=list(data.get("evidence_references", [])),
            authorized_scope_summary=data.get("authorized_scope_summary", ""),
            applicable_restrictions=list(data.get("applicable_restrictions", [])),
            provenance_token=provenance_token,
        )

    def _validate_post_transport_interpretation(
        self, interpretation: PostTransportResponseInterpretation,
    ) -> None:
        """Fail closed unless an audit record is bound to this exact evidence."""
        result = self.evidence_result
        if result is None:
            raise ValueError("post-transport interpretation requires evidence result")
        if (interpretation.program_id != self.program_id
                or interpretation.program_id != result.program_id
                or interpretation.result_id != result.result_id
                or interpretation.controlled_request_id != result.controlled_request_id
                or interpretation.bounded_plan_id != result.bounded_plan_id
                or interpretation.operation_category != result.operation_category.value
                or interpretation.evidence_lines_digest != evidence_lines_digest(result.evidence_collected)
                or interpretation.provenance_reference
                    != provenance_reference_from_token(result.provenance_token)):
            raise ValueError("post-transport interpretation provenance mismatch")


    @staticmethod
    def _reconstruct_security_test_case(data: dict) -> SecurityTestCase:
        """Reconstruct SecurityTestCase from dict."""
        return SecurityTestCase.from_dict(data)

    @staticmethod
    def _reconstruct_parameter_discovery_result(data: dict) -> ParameterDiscoveryResult:
        """Reconstruct ParameterDiscoveryResult from dict."""
        return ParameterDiscoveryResult.from_dict(data)


class WorkflowOrchestrator:
    """Orchestrates the end-to-end research workflow for Bug Bounty programs.
    
    This class manages state transitions through the architecture while:
    1. Preserving all existing security boundaries
    2. Ensuring deterministic behavior (same inputs = same outputs)
    3. Maintaining complete provenance traceability
    4. Preventing invalid state transitions (fail-closed)
    5. Never mutating source objects
    6. Performing no autonomous actions beyond state tracking
    """

    @staticmethod
    def create_analyst_from_config(
        analyst_type: Optional[str] = None,
        provider: Optional[ProviderBase] = None,
    ) -> Analyst:
        """Create an Analyst instance based on configuration.
        
        Args:
            analyst_type: Type of analyst ("stub", "mock", "nemotron", "scope-nemotron").
                          If None, reads from BUG_BOUNTY_ANALYST env var (default: "stub").
            provider: Optional provider to use. If None, creates appropriate provider.
            
        Returns:
            Analyst instance configured per settings.
        """
        import os
        
        if analyst_type is None:
            analyst_type = os.environ.get("BUG_BOUNTY_ANALYST", "stub").lower()
        
        if provider is None:
            # Create provider based on analyst_type
            if analyst_type in ("nemotron", "scope-nemotron"):
                provider = NemotronProvider()
            elif analyst_type == "mock":
                provider = MockAnalysisProvider()
            elif analyst_type == "nvidia-build":
                provider = NvidiaBuildProvider()
            else:  # stub
                provider = StubProvider(name="stub", model="stub-analyst-v1", api_key_env="STUB_API_KEY")
        
        # Determine analyst class
        if analyst_type == "scope-nemotron":
            return ScopeIntelligenceAnalyst(
                provider=provider,
                analyst_type="scope-analyst",
                model=provider.model,
            )
        elif analyst_type in ("nemotron", "mock", "nvidia-build"):
            return LLMAnalyst(
                provider=provider,
                analyst_type="llm" if analyst_type in ("nemotron", "nvidia-build") else "mock",
                model=provider.model,
            )
        else:  # stub
            return StubAnalyst()
    
    def __init__(
        self,
        research_planner: Optional[ResearchPlanner] = None,
        analyst: Optional[Analyst] = None,
        authorization_gate: Optional[AuthorizationGate] = None,
        controlled_execution_gate: Optional[ControlledExecutionGate] = None,
        evidence_executor: Optional[ControlledEvidenceExecutor] = None,
        program_recommender: Optional[ProgramRecommender] = None,
        strategy_translator: Optional[StrategyTaskTranslator] = None,
        workflow_repository: Optional[Any] = None
    ):
        """Initialize the workflow orchestrator with optional dependencies.
        
        Args:
            research_planner: For generating research tasks
            analyst: For AI analysis of programs
            authorization_gate: For human approval and authorization validation
            controlled_execution_gate: For creating controlled research requests
            evidence_executor: For collecting evidence from controlled requests
            program_recommender: For generating program recommendations
            strategy_translator: For translating strategies to tasks (V5.9)
            workflow_repository: Optional repository for persisting workflows
        """
        self.research_planner = research_planner or ResearchPlanner()
        self.analyst = analyst or self.create_analyst_from_config()
        from scope_validator import ScopeValidator
        
        self.authorization_gate = authorization_gate or AuthorizationGate(ScopeValidator())
        self.controlled_execution_gate = controlled_execution_gate or ControlledExecutionGate()
        
        # Register HTTP HEAD, HTTP GET, and Parameter Discovery adapters for external evidence collection (V4.1/V6.4/V6.5)
        # This allows strategy-driven tasks to use HTTP_HEAD_CHECK, HTTP_GET_EVIDENCE_CHECK, and PARAMETER_DISCOVERY operations
        if evidence_executor is None:
            self.evidence_executor = ControlledEvidenceExecutor(adapters=[
                HttpHeadEvidenceAdapter(), 
                HttpGetEvidenceAdapter(),
                ParameterDiscoveryAdapter()
            ])
        else:
            self.evidence_executor = evidence_executor
            
        self.program_recommender = program_recommender or ProgramRecommender()
        self.research_strategy_intelligence = ResearchStrategyIntelligence()
        self.strategy_translator = strategy_translator or StrategyTaskTranslator()
        self.workflow_repository = workflow_repository
        
        # Track workflow instances for testing (not used in production logic)
        self._workflow_instances: Dict[str, ResearchWorkflow] = {}
    
    def _compute_test_case_fingerprint(self, test_case: SecurityTestCase) -> str:
        """Compute deterministic fingerprint for a test case.
        
        Fingerprint is based on: program_id, hypothesis_id, parameter_binding.discovered_parameter_id,
        test_profile, and operation_category.
        
        Args:
            test_case: The SecurityTestCase to fingerprint
            
        Returns:
            32-character MD5 hex digest
        """
        param_binding = test_case.test_parameters.get("parameter_binding")
        if not param_binding:
            raise ValueError("Cannot compute fingerprint without parameter_binding")
        
        m = hashlib.md5()
        m.update(test_case.program_id.encode("utf-8"))
        m.update(test_case.hypothesis_id.encode("utf-8"))
        m.update(param_binding.get('discovered_parameter_id', '').encode("utf-8"))
        m.update(test_case.test_parameters.get('test_profile', '').encode("utf-8"))
        m.update(test_case.operation_category.value.encode("utf-8"))
        # Phase 18.6 (B3): conditional authorization dimension. Historical test
        # cases carry no authorization_differential attachment, so nothing is
        # appended and historical digests stay byte-identical. A differential
        # side appends the canonical JSON of its reference-only attachment
        # (differential_pair_id + role), making baseline != variant.
        attachment = test_case.test_parameters.get("authorization_differential")
        if attachment:
            m.update(json.dumps(attachment, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return m.hexdigest()[:32]

    def _compute_fingerprint_from_params(
        self,
        program_id: str,
        hypothesis_id: str,
        test_parameters: Dict[str, Any],
        operation_category: ControlledOperationCategory
    ) -> str:
        """Compute fingerprint from test parameters (for checking existing results).
        
        Args:
            program_id: Program identifier
            hypothesis_id: Hypothesis identifier
            test_parameters: Test parameters dict from EvidenceResult
            operation_category: Operation category
            
        Returns:
            32-character MD5 hex digest
        """
        param_binding = test_parameters.get("parameter_binding")
        if not param_binding:
            raise ValueError("Cannot compute fingerprint without parameter_binding in test_parameters")
        
        m = hashlib.md5()
        m.update(program_id.encode("utf-8"))
        m.update(hypothesis_id.encode("utf-8"))
        m.update(param_binding.get('discovered_parameter_id', '').encode("utf-8"))
        m.update(test_parameters.get('test_profile', '').encode("utf-8"))
        m.update(operation_category.value.encode("utf-8"))
        # Phase 18.6 (B3): same conditional authorization dimension as
        # _compute_test_case_fingerprint (must match for the same side).
        attachment = test_parameters.get("authorization_differential")
        if attachment:
            m.update(json.dumps(attachment, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return m.hexdigest()[:32]
    
    def _deduplicate_tasks(
        self,
        new_tasks: List[ResearchTask],
        existing_tasks: List[ResearchTask]
    ) -> List[ResearchTask]:
        """Deduplicate new tasks against existing tasks (V5.10).
        
        Prevents creating duplicate PROPOSED tasks when re-planning.
        Uses deterministic comparison based on task content.
        
        Args:
            new_tasks: Newly generated tasks to check
            existing_tasks: Already existing tasks in workflow
            
        Returns:
            Filtered list of new tasks with duplicates removed
        """
        if not existing_tasks:
            return new_tasks
        
        # Build lookup of existing task signatures
        existing_signatures = set()
        for task in existing_tasks:
            # For strategy tasks: use evidence_references (which contain strategy_id)
            # For planner tasks: use title + category + program_id
            if task.evidence_references:
                # Strategy task - use strategy reference
                for ref in task.evidence_references:
                    if ref.source_field == "research_strategy":
                        sig = f"strategy:{ref.source_value}:{task.operation_category.value}"
                        existing_signatures.add(sig)
                        break
                else:
                    # Fallback for strategy task without strategy reference
                    sig = f"task:{task.title}:{task.category.value}:{task.program_id}"
                    existing_signatures.add(sig)
            else:
                # Planner task or task without evidence references
                sig = f"task:{task.title}:{task.category.value}:{task.program_id}"
                existing_signatures.add(sig)
        
        # Filter new tasks
        unique_tasks = []
        for task in new_tasks:
            if task.evidence_references:
                # Check if it's a strategy task (has research_strategy reference)
                is_strategy_task = False
                is_dup = False
                for ref in task.evidence_references:
                    if ref.source_field == "research_strategy":
                        is_strategy_task = True
                        sig = f"strategy:{ref.source_value}:{task.operation_category.value}"
                        if sig in existing_signatures:
                            is_dup = True
                        break
                if is_strategy_task:
                    if not is_dup:
                        unique_tasks.append(task)
                else:
                    # Task with evidence refs but no strategy ref - use fallback signature
                    sig = f"task:{task.title}:{task.category.value}:{task.program_id}"
                    if sig not in existing_signatures:
                        unique_tasks.append(task)
            else:
                # Planner task without evidence references
                sig = f"task:{task.title}:{task.category.value}:{task.program_id}"
                if sig not in existing_signatures:
                    unique_tasks.append(task)
        
        # Return combined list: existing tasks + new unique tasks
        # This preserves history and enables idempotent re-planning
        return existing_tasks + unique_tasks
    
    def _with_workflow_updates(
        self,
        workflow: ResearchWorkflow,
        **updates
    ) -> ResearchWorkflow:
        """Create a new ResearchWorkflow with only specified fields updated.
        
        This centralized helper uses dataclasses.replace to preserve all
        unchanged fields automatically, eliminating the risk of manual
        field-by-field reconstruction silently dropping new fields.
        
        Args:
            workflow: The source workflow to copy from
            **updates: Fields to update (e.g., state=WorkflowState.PLANNED, 
                     research_tasks=new_tasks)
            
        Returns:
            New ResearchWorkflow instance with updates applied
        """
        return replace(workflow, **updates)
    
    def create_workflow(
        self,
        program: Program,
        *,
        generate_recommendation: bool = True,
        run_analysis: bool = True,
        provenance_token: Optional[ProvenanceToken] = None,
    ) -> ResearchWorkflow:
        """Create a new research workflow starting with a program.
        
        Args:
            program: The bug bounty program to research
            generate_recommendation: Whether to generate a recommendation
            run_analysis: Whether to run AI analysis
            provenance_token: Optional ProvenanceToken from ingestion transport
            
        Returns:
            ResearchWorkflow in CREATED state
        """
        workflow_id = str(uuid.uuid4())
        
        # Generate recommendation if requested
        recommendation = None
        if generate_recommendation:
            recommendation = self.program_recommender.recommend([program])[0] if self.program_recommender.recommend([program]) else None
        
        # Run analysis if requested
        analysis_result = None
        if run_analysis and self.analyst:
            analysis_result = self.analyst.analyze(program)
        
        # Create initial workflow
        workflow = ResearchWorkflow(
            workflow_id=workflow_id,
            program_id=program.program_id,
            state=WorkflowState.CREATED,
            program=program,
            recommendation=recommendation,
            analysis_result=analysis_result,
            processed_evidence_insight_ids=[],
            provenance_token=provenance_token,
        )
        
        # Track for testing purposes
        self._workflow_instances[workflow_id] = workflow
        
        return workflow
    
    def plan_research_tasks(self, workflow: ResearchWorkflow) -> ResearchWorkflow:
        """Transition workflow from CREATED/ANALYZED to PLANNED state.
        
        Runs the full V5.0-V5.9 intelligence pipeline:
        1. Vulnerability Intelligence (candidates, patterns, correlation, hypotheses)
        2. Reasoning Intelligence (reasoning insights)
        3. Research Strategy Intelligence (strategies)
        4. Strategy-to-Task Translation (V5.9)
        
        Args:
            workflow: The workflow to advance
            
        Returns:
            New workflow instance in PLANNED state
            
        Raises:
            ValueError: If transition is invalid
        """
        # Validate current state
        if workflow.state not in [WorkflowState.CREATED, WorkflowState.ANALYZED, WorkflowState.COMPLETED]:
            raise ValueError(f"Cannot plan research tasks from state {workflow.state}")
        
        # Run V5.0-V5.8 intelligence pipeline if analysis_result is available and not already run
        if workflow.analysis_result and not workflow.hypotheses:
            workflow = self.generate_vulnerability_intelligence(workflow)
        
        if workflow.analysis_result and not workflow.reasoning_insights:
            workflow = self.generate_reasoning_intelligence(workflow)
        
        if workflow.analysis_result and not workflow.strategies:
            workflow = self.generate_research_strategies(workflow)
        
        # Phase 15D.4: Include bootstrap evidence references in evidence chain for re-planning
        # These are EvidenceReference objects with source_field="http_body" from HTTP_GET_EVIDENCE_CHECK
        bootstrap_evidence = getattr(workflow, 'bootstrap_evidence_references', [])
        
        # V5.9: Translate strategies to tasks
        strategy_tasks = self.strategy_translator.translate(
            program=workflow.program,
            strategies=workflow.strategies,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            bootstrap_evidence_references=bootstrap_evidence,
        )
        
        # Also get planner-based tasks for backward compatibility
        planner_tasks = self.research_planner.plan_research_tasks(
            workflow.program,
            workflow.recommendation,
            workflow.analysis_result
        )
        
        # Combine tasks (planner tasks first, then strategy tasks)
        all_tasks = planner_tasks + strategy_tasks
        
        # V5.10: Deduplicate tasks against existing tasks in workflow
        # Prevents duplicate PROPOSED tasks when re-planning
        all_tasks = self._deduplicate_tasks(all_tasks, workflow.research_tasks)
        
        # Create new workflow instance with updated state and tasks
        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.PLANNED,
            research_tasks=all_tasks,
            execution_history=workflow.execution_history + ["planned_research_tasks"],
        )
        
        # Track for testing
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        
        return new_workflow
    
    def plan_bootstrap_evidence(
        self,
        workflow: ResearchWorkflow,
        target_url: str,
        rationale: Optional[str] = None,
    ) -> ResearchWorkflow:
        """Plan the Phase 29.1 bootstrap evidence task for an explicit,
        human-selected target (fail-closed; additive to the existing
        planning lifecycle; no new state).

        Validates the target against the workflow program's scope via a
        READ-ONLY consult of the EXISTING ScopeValidator semantics, then
        DELEGATES task construction to the EXISTING
        StrategyTaskTranslator.create_bootstrap_evidence_task and merges
        the result through the EXISTING _deduplicate_tasks mechanism.

        Guarantees:
        - Zero network activity (planning only; execution remains the
          separately-approved controlled path).
        - No provenance minting, no credentials, no new budget.
        - Idempotent: repeated invocation with the same target creates
          no duplicate task (deterministic translator task ID +
          _deduplicate_tasks); when nothing changes and the workflow is
          already PLANNED, the SAME workflow is returned unchanged.
        - State-guarded: CREATED/ANALYZED/PLANNED → PLANNED (the same
          CREATED→PLANNED transition plan_research_tasks performs);
          every other state fails closed.

        Raises:
            ValueError: If workflow context is invalid, or
                BootstrapPlanningError (a ValueError) for unsupported
                scheme / malformed target / out-of-scope target.
        """
        from agent.hunting_bootstrap import (
            BootstrapPlanningError, DEFAULT_BOOTSTRAP_RATIONALE,
            build_bootstrap_task)

        if not isinstance(workflow, ResearchWorkflow):
            raise ValueError(
                f"plan_bootstrap_evidence requires a ResearchWorkflow, got "
                f"{type(workflow).__name__}")
        if workflow.state not in (
                WorkflowState.CREATED, WorkflowState.ANALYZED,
                WorkflowState.PLANNED):
            raise ValueError(
                f"Cannot plan bootstrap evidence from state {workflow.state}")
        if workflow.program is None:
            raise ValueError("Cannot plan bootstrap evidence without a program")
        if rationale is None:
            rationale = DEFAULT_BOOTSTRAP_RATIONALE
        if not isinstance(rationale, str) or not rationale.strip():
            raise ValueError("rationale must be a non-empty string")

        # Fail-closed target validation + delegation to the EXISTING
        # translator (raises BootstrapPlanningError on any rejection).
        task = build_bootstrap_task(
            workflow.program, target_url, rationale=rationale)

        # Merge + dedup through the EXISTING mechanism (deterministic).
        combined_tasks = self._deduplicate_tasks(
            [task], list(workflow.research_tasks))

        if len(combined_tasks) == len(workflow.research_tasks):
            # Idempotent repeat: the bootstrap task already existed.
            if workflow.state == WorkflowState.PLANNED:
                return workflow  # unchanged — no duplicate, no state churn
            return self._with_workflow_updates(
                workflow,
                state=WorkflowState.PLANNED,
                execution_history=workflow.execution_history
                + ["bootstrap_evidence_planned"],
            )

        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.PLANNED,
            research_tasks=combined_tasks,
            execution_history=workflow.execution_history
            + ["bootstrap_evidence_planned"],
        )
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def plan_parameter_discovery_evidence(
        self, workflow: ResearchWorkflow,
    ) -> ResearchWorkflow:
        """Attach the existing hunting parameter-discovery task.

        Task construction remains delegated to
        :func:`agent.hunting_integration.plan_parameter_discovery_task`.
        This seam neither authorizes nor executes it; the proposed task
        re-enters the established approval, authorization, and execution flow.
        """
        from agent.hunting_integration import plan_parameter_discovery_task

        if not isinstance(workflow, ResearchWorkflow):
            raise ValueError(
                "plan_parameter_discovery_evidence requires a ResearchWorkflow, "
                f"got {type(workflow).__name__}")
        if workflow.state not in (
                WorkflowState.EVIDENCE_COLLECTED, WorkflowState.PLANNED):
            raise ValueError(
                "Cannot plan parameter discovery from state "
                f"{workflow.state}")

        task, _ = plan_parameter_discovery_task(workflow)
        combined_tasks = self._deduplicate_tasks([task], list(workflow.research_tasks))
        if len(combined_tasks) == len(workflow.research_tasks):
            return workflow

        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.PLANNED,
            research_tasks=combined_tasks,
            execution_history=workflow.execution_history
            + ["parameter_discovery_planned"],
        )
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def await_human_approval(self, workflow: ResearchWorkflow) -> ResearchWorkflow:
        """Transition workflow from PLANNED to AWAITING_APPROVAL state.
        
        Args:
            workflow: The workflow to advance
            
        Returns:
            New workflow instance in AWAITING_APPROVAL state
        """
        if workflow.state != WorkflowState.PLANNED:
            raise ValueError(f"Cannot await human approval from state {workflow.state}")
        
        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.AWAITING_APPROVAL,
            execution_history=workflow.execution_history + ["awaiting_human_approval"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def record_human_decision(
        self,
        workflow: ResearchWorkflow,
        task_id: str,
        decision: DecisionType,
        reviewer: str,
        rationale: str = ""
    ) -> ResearchWorkflow:
        """Record human decision on a research task.
        
        Args:
            workflow: The workflow in AWAITING_APPROVAL state
            task_id: ID of the research task being decided upon
            decision: Human decision (APPROVED or REJECTED)
            reviewer: Identifier of the human reviewer
            rationale: Explanation for the decision
            
        Returns:
            New workflow instance with decision recorded
            
        Raises:
            ValueError: If transition is invalid or task not found
        """
        if workflow.state != WorkflowState.AWAITING_APPROVAL:
            raise ValueError(f"Cannot record human decision from state {workflow.state}")
        
        # Find the task
        task = None
        for t in workflow.research_tasks:
            if t.task_id == task_id:
                task = t
                break
        
        if task is None:
            raise ValueError(f"Task {task_id} not found in workflow")
        
        # Create the decision record
        task_decision = ResearchTaskDecision(
            task_id=task_id,
            decision=decision,
            reviewer=reviewer,
            rationale=rationale
        )
        
        # Determine next state based on decision
        if decision == DecisionType.APPROVED:
            next_state = WorkflowState.APPROVED
        else:  # REJECTED
            next_state = WorkflowState.BLOCKED
        
        new_workflow = self._with_workflow_updates(
            workflow,
            state=next_state,
            task_decision=task_decision,
            execution_history=workflow.execution_history + [f"human_decision_{decision.value}"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def approve_security_test_case(
        self,
        workflow: ResearchWorkflow,
        test_case_id: str,
        reviewer: str,
        rationale: str = ""
    ) -> ResearchWorkflow:
        """Approve a security test case for execution (per-test-case human approval).
        
        This method records explicit human approval for AI-generated security test cases
        that do not have a parent ResearchTask with workflow-level approval. Only test
        cases with task_id=None (AI-generated) require per-test-case approval.
        
        V6.1 test cases with task_id != None use workflow.task_decision for approval
        and do not need per-test-case approval.
        
        Args:
            workflow: The workflow in EXECUTING state (or later) with security_test_cases
            test_case_id: ID of the SecurityTestCase to approve
            reviewer: Identifier of the human reviewer (required, non-empty)
            rationale: Explanation for the approval (required, non-empty)
            
        Returns:
            New workflow instance with test_case_decisions updated
            
        Raises:
            ValueError: If workflow state invalid, test case not found, cross-program
                       violation, test case not VALID, not AI-generated, already decided,
                       or missing reviewer/rationale
        """
        # 1. Validate workflow state - must be in a state where test cases can be executed
        valid_states = [
            WorkflowState.EXECUTING,
            WorkflowState.EVIDENCE_COLLECTED,
            WorkflowState.COMPLETED,
        ]
        if workflow.state not in valid_states:
            raise ValueError(
                f"Cannot approve security test case from state {workflow.state}. "
                f"Must be one of: {[s.value for s in valid_states]}"
            )
        
        # 2. Validate reviewer identity
        if not reviewer or not reviewer.strip():
            raise ValueError("Reviewer identity is required and cannot be empty")
        
        # 3. Validate rationale
        if not rationale or not rationale.strip():
            raise ValueError("Approval rationale is required and cannot be empty")
        
        # 4. Find the test case in workflow
        test_case = None
        for tc in workflow.security_test_cases:
            if tc.test_case_id == test_case_id:
                test_case = tc
                break
        
        if test_case is None:
            raise ValueError(f"Test case {test_case_id} not found in workflow")
        
        # 5. Cross-program isolation: test case must belong to workflow's program
        if test_case.program_id != workflow.program_id:
            raise ValueError(
                f"Cross-program approval blocked: test_case program_id={test_case.program_id} "
                f"!= workflow program_id={workflow.program_id}"
            )
        
        # 6. Test case must be VALID (cannot approve invalid test cases)
        if test_case.validation_status != TestCaseValidationStatus.VALID:
            raise ValueError(
                f"Cannot approve invalid test case: {test_case.validation_status.value} - "
                f"{test_case.validation_rationale}"
            )
        
        # 7. Only AI-generated test cases (task_id is None) require per-test-case approval
        # V6.1 test cases with task_id != None use workflow.task_decision
        if test_case.task_id is not None:
            raise ValueError(
                f"Test case {test_case_id} is a V6.1 test case linked to ResearchTask "
                f"{test_case.task_id}. Use workflow-level approval instead."
            )
        
        # 8. Check if already decided (idempotency check)
        existing_decision = workflow.test_case_decisions.get(test_case_id)
        if existing_decision:
            if existing_decision.decision == DecisionType.APPROVED:
                raise ValueError(f"Test case {test_case_id} is already APPROVED")
            elif existing_decision.decision == DecisionType.REJECTED:
                raise ValueError(f"Test case {test_case_id} is already REJECTED and cannot be approved")
        
        # 9. Create the decision record (reuse ResearchTaskDecision with test_case_id as task_id)
        test_case_decision = ResearchTaskDecision(
            task_id=test_case_id,
            decision=DecisionType.APPROVED,
            reviewer=reviewer.strip(),
            rationale=rationale.strip()
        )
        
        # 10. Update test_case_decisions dict (preserve existing)
        updated_test_case_decisions = dict(workflow.test_case_decisions)
        updated_test_case_decisions[test_case_id] = test_case_decision
        
        # 11. Create new workflow with updated decisions - state unchanged
        new_workflow = self._with_workflow_updates(
            workflow,
            test_case_decisions=updated_test_case_decisions,
            execution_history=workflow.execution_history + [f"security_test_case_approved:{test_case_id[:16]}..."],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def reject_security_test_case(
        self,
        workflow: ResearchWorkflow,
        test_case_id: str,
        reviewer: str,
        rationale: str = ""
    ) -> ResearchWorkflow:
        """Reject a security test case (per-test-case human rejection).
        
        This method records explicit human rejection for AI-generated security test cases
        that do not have a parent ResearchTask with workflow-level approval. Only test
        cases with task_id=None (AI-generated) require per-test-case rejection.
        
        V6.1 test cases with task_id != None use workflow.task_decision for approval
        and do not need per-test-case rejection.
        
        Args:
            workflow: The workflow in EXECUTING state (or later) with security_test_cases
            test_case_id: ID of the SecurityTestCase to reject
            reviewer: Identifier of the human reviewer (required, non-empty)
            rationale: Explanation for the rejection (required, non-empty)
            
        Returns:
            New workflow instance with test_case_decisions updated
            
        Raises:
            ValueError: If workflow state invalid, test case not found, cross-program
                       violation, test case not VALID, not AI-generated, already decided,
                       or missing reviewer/rationale
        """
        # 1. Validate workflow state - must be in a state where test cases can be executed
        valid_states = [
            WorkflowState.EXECUTING,
            WorkflowState.EVIDENCE_COLLECTED,
            WorkflowState.COMPLETED,
        ]
        if workflow.state not in valid_states:
            raise ValueError(
                f"Cannot reject security test case from state {workflow.state}. "
                f"Must be one of: {[s.value for s in valid_states]}"
            )
        
        # 2. Validate reviewer identity
        if not reviewer or not reviewer.strip():
            raise ValueError("Reviewer identity is required and cannot be empty")
        
        # 3. Validate rationale
        if not rationale or not rationale.strip():
            raise ValueError("Rejection rationale is required and cannot be empty")
        
        # 4. Find the test case in workflow
        test_case = None
        for tc in workflow.security_test_cases:
            if tc.test_case_id == test_case_id:
                test_case = tc
                break
        
        if test_case is None:
            raise ValueError(f"Test case {test_case_id} not found in workflow")
        
        # 5. Cross-program isolation: test case must belong to workflow's program
        if test_case.program_id != workflow.program_id:
            raise ValueError(
                f"Cross-program rejection blocked: test_case program_id={test_case.program_id} "
                f"!= workflow program_id={workflow.program_id}"
            )
        
        # 6. Test case must be VALID (cannot reject invalid test cases)
        if test_case.validation_status != TestCaseValidationStatus.VALID:
            raise ValueError(
                f"Cannot reject invalid test case: {test_case.validation_status.value} - "
                f"{test_case.validation_rationale}"
            )
        
        # 7. Only AI-generated test cases (task_id is None) require per-test-case rejection
        # V6.1 test cases with task_id != None use workflow.task_decision
        if test_case.task_id is not None:
            raise ValueError(
                f"Test case {test_case_id} is a V6.1 test case linked to ResearchTask "
                f"{test_case.task_id}. Use workflow-level rejection instead."
            )
        
        # 8. Check if already decided (idempotency check)
        existing_decision = workflow.test_case_decisions.get(test_case_id)
        if existing_decision:
            if existing_decision.decision == DecisionType.REJECTED:
                raise ValueError(f"Test case {test_case_id} is already REJECTED")
            elif existing_decision.decision == DecisionType.APPROVED:
                raise ValueError(f"Test case {test_case_id} is already APPROVED and cannot be rejected")
        
        # 9. Create the decision record (reuse ResearchTaskDecision with test_case_id as task_id)
        test_case_decision = ResearchTaskDecision(
            task_id=test_case_id,
            decision=DecisionType.REJECTED,
            reviewer=reviewer.strip(),
            rationale=rationale.strip()
        )
        
        # 10. Update test_case_decisions dict (preserve existing)
        updated_test_case_decisions = dict(workflow.test_case_decisions)
        updated_test_case_decisions[test_case_id] = test_case_decision
        
        # 11. Create new workflow with updated decisions - state unchanged
        new_workflow = self._with_workflow_updates(
            workflow,
            test_case_decisions=updated_test_case_decisions,
            execution_history=workflow.execution_history + [f"security_test_case_rejected:{test_case_id[:16]}..."],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def authorize_task(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Authorize an approved research task through the authorization gate.
        
        Args:
            workflow: The workflow in APPROVED state with a task decision
            
        Returns:
            New workflow instance either in EXECUTING state (if authorized) 
            or BLOCKED state (if not authorized)
            
        Raises:
            ValueError: If transition is invalid or missing prerequisites
        """
        if workflow.state != WorkflowState.APPROVED:
            raise ValueError(f"Cannot authorize from state {workflow.state}")
        
        if not workflow.task_decision:
            raise ValueError("Cannot authorize without a task decision")
        
        if workflow.task_decision.decision != DecisionType.APPROVED:
            raise ValueError("Can only authorize approved tasks")
        
        # Find the specific task that was approved by matching task_id from the decision
        approved_task = None
        if workflow.task_decision and workflow.task_decision.task_id:
            for task in workflow.research_tasks:
                if task.task_id == workflow.task_decision.task_id:
                    approved_task = task
                    break
        
        if not approved_task:
            raise ValueError(f"Approved task {workflow.task_decision.task_id if workflow.task_decision else 'unknown'} not found in workflow")
        
        # Authorize the task using the authorization gate
        auth_decision = self.authorization_gate.authorize(
            workflow.program, approved_task, workflow.provenance_token)
        
        if auth_decision == AuthorizationDecision.AUTHORIZED:
            # Authorization succeeded, create bounded research plan and controlled request
            
            # Get operation category from task (V5.9), default to LOCAL_VALIDATION for backward compatibility
            task_operation_category = getattr(approved_task, 'operation_category', ControlledOperationCategory.LOCAL_VALIDATION)
            
            # Derive authorized scope summary from program's actual scope for accurate provenance
            authorized_scope_summary = self._derive_authorized_scope_summary(workflow.program)
            applicable_restrictions = self._derive_applicable_restrictions(workflow.program)
            
            bounded_plan = BoundedResearchPlan(
                task_id=approved_task.task_id,
                program_id=workflow.program_id,
                decision=workflow.task_decision.decision,
                reviewer=workflow.task_decision.reviewer,
                decision_rationale=workflow.task_decision.rationale,
                authorization_decision=auth_decision,
                authorization_rationale="Within scope and restrictions",
                title=approved_task.title,
                description=approved_task.description,
                category=approved_task.category.value,
                priority=approved_task.priority.value,
                rationale=approved_task.rationale,
                operation_category=task_operation_category.value,
                evidence_references=approved_task.evidence_references,
                authorized_scope_summary=authorized_scope_summary,
                applicable_restrictions=applicable_restrictions,
                provenance_token=workflow.provenance_token,
            )
            
            # Create controlled research request using task's operation category
            try:
                controlled_request = self.controlled_execution_gate.create_controlled_request(
                    bounded_plan,
                    task_operation_category,
                    f"{task_operation_category.value} for research task"
                )
                
                # Move to executing
                new_workflow = self._with_workflow_updates(
                    workflow,
                    state=WorkflowState.EXECUTING,
                    bounded_research_plan=bounded_plan,
                    controlled_research_request=controlled_request,
                    execution_history=workflow.execution_history + ["authorized_and_created_controlled_request"],
                )
                
            except ValueError as e:
                # Gate rejected the bounded plan (should not happen if authorization succeeded, but handle anyway)
                new_workflow = self._with_workflow_updates(
                    workflow,
                    state=WorkflowState.BLOCKED,
                    execution_history=workflow.execution_history + [f"authorization_failed: {str(e)}"],
                    error_rationale=str(e),
                )
        else:
            # Authorization failed
            new_workflow = self._with_workflow_updates(
                workflow,
                state=WorkflowState.BLOCKED,
                execution_history=workflow.execution_history + [f"authorization_blocked: {auth_decision.value}"],
                error_rationale=f"Authorization failed: {auth_decision.value}",
            )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def _derive_authorized_scope_summary(self, program: Program) -> str:
        """Derive a human-readable authorized scope summary from the program's scope.
        
        This replaces the hardcoded test value with actual scope information for
        accurate provenance in EvidenceResult and downstream artifacts.
        
        Args:
            program: The bug bounty program with loaded scope
            
        Returns:
            Comma-separated summary of in-scope assets (domains/URLs), or empty string if no scope
        """
        if not program or not program.scope or not program.scope.in_scope:
            return ""
        
        # Collect in-scope asset values, prioritizing domains and URLs for readability
        domains = []
        urls = []
        others = []
        
        for asset in program.scope.in_scope:
            if asset.asset_type == AssetType.DOMAIN:
                domains.append(asset.value)
            elif asset.asset_type == AssetType.URL:
                urls.append(asset.value)
            else:
                others.append(f"{asset.asset_type.value}:{asset.value}")
        
        parts = []
        if domains:
            parts.append(", ".join(domains))
        if urls:
            parts.append(", ".join(urls))
        if others:
            parts.append(", ".join(others))
        
        return "; ".join(parts)
    
    def _derive_applicable_restrictions(self, program: Program) -> list[str]:
        """Derive applicable restrictions from program and its scope.
        
        Args:
            program: The bug bounty program
            
        Returns:
            List of restriction strings applicable to this program
        """
        restrictions = []
        
        # Program-level restrictions
        if program and program.restrictions:
            restrictions.extend(program.restrictions)
        
        # Scope-level restrictions
        if program and program.scope and program.scope.restrictions:
            for r in program.scope.restrictions:
                restrictions.append(r.value)
        
        return list(set(restrictions))  # Deduplicate
    
    def execute_controlled_research(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Execute the controlled research request.
        
        Args:
            workflow: The workflow in EXECUTING state
            
        Returns:
            New workflow instance in EVIDENCE_COLLECTED state
            
        Raises:
            ValueError: If transition is invalid or missing prerequisites
        """
        if workflow.state != WorkflowState.EXECUTING:
            raise ValueError(f"Cannot execute from state {workflow.state}")
        
        if not workflow.controlled_research_request:
            raise ValueError("Cannot execute without controlled research request")
        
        # Validate the controlled research request
        validation_result = self.controlled_execution_gate.validate_request(
            workflow.controlled_research_request
        )
        if validation_result != ExecutionValidationResult.VALID:
            # Validation failed, move to blocked state
            new_workflow = self._with_workflow_updates(
                workflow,
                state=WorkflowState.BLOCKED,
                execution_history=workflow.execution_history + ["execution_validation_failed"],
                error_rationale=validation_result.value,
            )
            self._workflow_instances[new_workflow.workflow_id] = new_workflow
            return new_workflow
        
        # Load program scope into HttpGetEvidenceAdapter's scope validator before execution
        # This ensures the adapter has the correct scope for runtime validation
        if workflow.controlled_research_request.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            for adapter in self.evidence_executor.adapters:
                if isinstance(adapter, HttpGetEvidenceAdapter):
                    # Load the program's scope into the adapter's validator
                    if workflow.program and workflow.program.scope:
                        adapter.scope_validator.load_scope(workflow.program.scope)
                    break
        
        # Execute the evidence collection - adapter now returns tuple for PARAMETER_DISCOVERY
        evidence_result, param_discovery_result = self.evidence_executor.collect_evidence(
            workflow.controlled_research_request
        )
        
        # If this is a PARAMETER_DISCOVERY operation, store the ParameterDiscoveryResult
        parameter_discovery_results = dict(getattr(workflow, 'parameter_discovery_results', {}))
        if workflow.controlled_research_request.operation_category == ControlledOperationCategory.PARAMETER_DISCOVERY:
            if param_discovery_result:
                # Key by program_id for SecurityTestGenerator consumption
                parameter_discovery_results[workflow.program_id] = param_discovery_result
        
        # Phase 15D.4: Extract bootstrap body evidence from HTTP_GET_EVIDENCE_CHECK results
        # This enables the evidence chain: HTTP_GET_EVIDENCE_CHECK → body evidence → PARAMETER_DISCOVERY
        bootstrap_evidence_references = list(getattr(workflow, 'bootstrap_evidence_references', []))
        if workflow.controlled_research_request.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            extracted_refs = extract_body_evidence_for_parameter_discovery(evidence_result)
            if extracted_refs:
                bootstrap_evidence_references.extend(extracted_refs)
        
        # Move to evidence collected state
        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.EVIDENCE_COLLECTED,
            evidence_result=evidence_result,
            parameter_discovery_results=parameter_discovery_results,
            bootstrap_evidence_references=bootstrap_evidence_references,
            execution_history=workflow.execution_history + ["evidence_collected"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def _create_parameter_discovery_result(self, evidence_result: EvidenceResult) -> Optional[ParameterDiscoveryResult]:
        """Create a ParameterDiscoveryResult from an EvidenceResult for PARAMETER_DISCOVERY.
        
        Extracts the parameter artifacts from the evidence_collected field where
        they are stored as JSON by the ParameterDiscoveryAdapter.
        
        Args:
            evidence_result: The EvidenceResult from parameter discovery execution
            
        Returns:
            ParameterDiscoveryResult if parameter artifacts found, None otherwise
        """
        # Look for ParameterArtifacts JSON in evidence_collected
        import json
        param_artifacts = []
        
        for evidence_item in evidence_result.evidence_collected:
            if evidence_item.startswith("ParameterArtifacts: "):
                try:
                    json_str = evidence_item[len("ParameterArtifacts: "):]
                    param_artifacts = json.loads(json_str)
                    break
                except (json.JSONDecodeError, ValueError):
                    pass
        
        if not param_artifacts:
            return None
        
        # Convert artifacts to DiscoveredParameter objects
        from agent.parameter_artifact import DiscoveredParameter
        discovered_parameters = []
        for p_data in param_artifacts:
            try:
                discovered_parameters.append(DiscoveredParameter.from_dict(p_data))
            except (ValueError, KeyError):
                pass
        
        if not discovered_parameters:
            return None
        
        # Create ParameterDiscoveryResult
        return ParameterDiscoveryResult(
            result_id=evidence_result.result_id,
            controlled_request_id=evidence_result.controlled_request_id,
            bounded_plan_id=evidence_result.bounded_plan_id,
            program_id=evidence_result.program_id,
            operation_category=evidence_result.operation_category,
            execution_rationale=evidence_result.execution_rationale,
            status=evidence_result.status,
            status_rationale=evidence_result.status_rationale,
            discovered_parameters=discovered_parameters,
            decision=evidence_result.decision,
            reviewer=evidence_result.reviewer,
            decision_rationale=evidence_result.decision_rationale,
            authorization_decision=evidence_result.authorization_decision,
            authorization_rationale=evidence_result.authorization_rationale,
            title=evidence_result.title,
            description=evidence_result.description,
            category=evidence_result.category,
            priority=evidence_result.priority,
            rationale=evidence_result.rationale,
            evidence_references=evidence_result.evidence_references,
            authorized_scope_summary=evidence_result.authorized_scope_summary,
            applicable_restrictions=evidence_result.applicable_restrictions,
        )

    def _create_controlled_request_from_test_case(
        self,
        test_case: SecurityTestCase,
        workflow: ResearchWorkflow,
        execution_rationale: str = ""
    ) -> ControlledResearchRequest:
        """Create a ControlledResearchRequest from a SecurityTestCase (V6.1).
        
        This converts a bounded security test case specification into a controlled
        research request that can be executed through the existing canonical pipeline.
        All information is derived from the test case and workflow provenance -
        no new targets, URLs, or parameters are invented.
        
        Args:
            test_case: The SecurityTestCase to convert (must be VALID)
            workflow: The parent workflow (for provenance and context)
            execution_rationale: Explanation for why this test case is being executed
            
        Returns:
            ControlledResearchRequest ready for execution
            
        Raises:
            ValueError: If test case is invalid, missing provenance, or cross-program
        """
        # Validate test case is VALID
        if test_case.validation_status != TestCaseValidationStatus.VALID:
            raise ValueError(f"Cannot execute invalid test case: {test_case.validation_status.value} - {test_case.validation_rationale}")
        
        # Cross-program isolation: test case must belong to workflow's program
        if test_case.program_id != workflow.program_id:
            raise ValueError(f"Cross-program execution blocked: test_case program_id={test_case.program_id} != workflow program_id={workflow.program_id}")
        
        # Require bounded_research_plan for authorization provenance
        if not workflow.bounded_research_plan:
            raise ValueError("Cannot create controlled request without bounded research plan")
        
        # Determine approval source based on test case type
        # V6.1 test cases have task_id (linked to approved ResearchTask) -> use workflow.task_decision
        # AI-generated test cases have task_id = None -> require per-test-case approval
        if test_case.task_id:
            # V6.1 test case: use workflow-level approval from the parent ResearchTask
            if not workflow.task_decision or workflow.task_decision.decision != DecisionType.APPROVED:
                raise ValueError("Cannot create controlled request without human approval for task")
            test_case_decision = workflow.task_decision
        else:
            # AI-generated test case: require explicit per-test-case approval
            test_case_decision = workflow.test_case_decisions.get(test_case.test_case_id)
            if not test_case_decision or test_case_decision.decision != DecisionType.APPROVED:
                raise ValueError(f"Cannot create controlled request without human approval for AI test case {test_case.test_case_id}")
        
        # Note: Authorization decision is validated by ControlledExecutionGate.validate_request
        # to ensure consistent BLOCKED result instead of FAILED
        
        # Build deterministic request_id from test_case_id and operation
        request_id = f"req-{test_case.test_case_id}-{test_case.operation_category.value}"
        
        # Use the bounded_research_plan's task_id as bounded_plan_id for provenance
        bounded_plan_id = workflow.bounded_research_plan.task_id
        
        # Create controlled request - all data derived from test case and workflow provenance
        # Use the appropriate approval decision
        return ControlledResearchRequest(
            request_id=request_id,
            bounded_plan_id=bounded_plan_id,
            program_id=workflow.program_id,
            decision=test_case_decision.decision,
            reviewer=test_case_decision.reviewer,
            decision_rationale=test_case_decision.rationale,
            authorization_decision=workflow.bounded_research_plan.authorization_decision,
            authorization_rationale=workflow.bounded_research_plan.authorization_rationale,
            title=test_case.test_objective or "Security test case execution",
            description=f"Execution of {test_case.operation_category.value} for hypothesis {test_case.hypothesis_id}",
            category="security_test_execution",
            priority="medium",
            rationale=test_case.test_objective,
            evidence_references=test_case.evidence_references.copy(),
            authorized_scope_summary=test_case.authorized_scope_summary,
            applicable_restrictions=test_case.applicable_restrictions.copy(),
            operation_category=test_case.operation_category,
            execution_rationale=execution_rationale or f"Execute {test_case.operation_category.value} for {test_case.test_case_id[:16]}...",
            test_parameters={
                **test_case.test_parameters.copy(),
                "hypothesis_id": test_case.hypothesis_id,
                # Phase 31 binds a live authorization to this exact test case.
                # Preserve the existing test-case identity when translating the
                # validated specification into its controlled request.
                "test_case_id": test_case.test_case_id,
            },
            provenance_token=workflow.provenance_token,
        )

    def execute_security_test_cases(
        self,
        workflow: ResearchWorkflow,
        test_case_ids: Optional[List[str]] = None
    ) -> ResearchWorkflow:
        """Execute SecurityTestCase objects through the canonical controlled execution pipeline (V6.1).
        
        This method reuses the existing execute_controlled_research() architecture by:
        1. Converting each VALID SecurityTestCase to a ControlledResearchRequest
        2. Validating through ControlledExecutionGate
        3. Executing through ControlledEvidenceExecutor (which delegates to HttpHeadEvidenceAdapter for HTTP_HEAD_CHECK)
        4. Collecting EvidenceResult mapped by test_case_id
        
        Args:
            workflow: The workflow in EXECUTING state with security_test_cases populated
            test_case_ids: Optional list of specific test_case_ids to execute.
                          If None, executes all VALID test cases.
            
        Returns:
            New workflow instance in EVIDENCE_COLLECTED state with test_case_evidence_results populated
            
        Raises:
            ValueError: If workflow state invalid, no test cases, or cross-program violation
        """
        # Validate workflow state
        if workflow.state != WorkflowState.EXECUTING:
            raise ValueError(f"Cannot execute test cases from state {workflow.state}. Must be EXECUTING.")
        
        # Must have security_test_cases
        if not workflow.security_test_cases:
            raise ValueError("Cannot execute test cases: no security_test_cases in workflow")
        
        # Determine which test cases to execute
        if test_case_ids is not None:
            # Execute specific test cases - validate they belong to this workflow
            test_cases_to_execute = []
            for tc_id in test_case_ids:
                found = False
                for tc in workflow.security_test_cases:
                    if tc.test_case_id == tc_id:
                        # Cross-program check
                        if tc.program_id != workflow.program_id:
                            raise ValueError(f"Cross-program test case selection blocked: {tc_id}")
                        test_cases_to_execute.append(tc)
                        found = True
                        break
                if not found:
                    raise ValueError(f"Test case {tc_id} not found in workflow")
        else:
            # Execute all VALID test cases
            test_cases_to_execute = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        
        if not test_cases_to_execute:
            raise ValueError("No valid test cases to execute")
        
        # Track execution results
        test_case_evidence_results = dict(workflow.test_case_evidence_results)  # Preserve existing
        execution_history_entry = f"security_test_execution_started: {len(test_cases_to_execute)} test cases"
        
        # Execute each test case through the canonical pipeline
        for test_case in test_cases_to_execute:
            try:
                # Convert test case to controlled research request
                controlled_request = self._create_controlled_request_from_test_case(
                    test_case=test_case,
                    workflow=workflow,
                    execution_rationale=f"V6.1 security test execution: {test_case.operation_category.value}"
                )
                
                # Duplicate fingerprint suppression (V6.1)
                # Compute fingerprint for this test case
                param_binding = test_case.test_parameters.get("parameter_binding")
                duplicate_found = False
                if param_binding:
                    fingerprint = self._compute_test_case_fingerprint(test_case)
                    
                    # Check against already executed test cases in THIS workflow (persists across calls)
                    # Only check results that have the right structure (parameter_binding with discovered_parameter_id)
                    for existing_tc_id, existing_result in workflow.test_case_evidence_results.items():
                        existing_test_params = existing_result.test_parameters
                        if existing_test_params:
                            existing_pb = existing_test_params.get("parameter_binding")
                            if existing_pb and existing_pb.get('discovered_parameter_id'):
                                try:
                                    existing_fp = self._compute_fingerprint_from_params(
                                        test_case.program_id, test_case.hypothesis_id, existing_test_params, test_case.operation_category
                                    )
                                    if existing_fp == fingerprint:
                                        # Duplicate found - create DUPLICATE evidence result
                                        evidence_result = EvidenceResult(
                                            result_id=f"res-{controlled_request.request_id}-{controlled_request.operation_category.value}",
                                            controlled_request_id=controlled_request.request_id,
                                            bounded_plan_id=controlled_request.bounded_plan_id,
                                            program_id=controlled_request.program_id,
                                            operation_category=controlled_request.operation_category,
                                            execution_rationale=controlled_request.execution_rationale,
                                            status=EvidenceResultStatus.DUPLICATE,
                                            status_rationale=f"Duplicate test case fingerprint suppressed: {fingerprint}",
                                            evidence_collected=[],
                                            decision=controlled_request.decision.value,
                                            reviewer=controlled_request.reviewer,
                                            decision_rationale=controlled_request.decision_rationale,
                                            authorization_decision=controlled_request.authorization_decision.value,
                                            authorization_rationale=controlled_request.authorization_rationale,
                                            title=controlled_request.title,
                                            description=controlled_request.description,
                                            category=controlled_request.category,
                                            priority=controlled_request.priority,
                                            rationale=controlled_request.rationale,
                                            evidence_references=[ref.to_dict() for ref in controlled_request.evidence_references],
                                            authorized_scope_summary=controlled_request.authorized_scope_summary,
                                            applicable_restrictions=controlled_request.applicable_restrictions.copy(),
                                            test_parameters=controlled_request.test_parameters.copy(),
                                        )
                                        test_case_evidence_results[test_case.test_case_id] = evidence_result
                                        duplicate_found = True
                                        break
                                except ValueError:
                                    # Skip results that don't have the right fingerprint structure
                                    pass
                    
                    # Also check against other test cases in the CURRENT batch to avoid duplicates within same execution
                    if not duplicate_found:
                        for other_tc in test_cases_to_execute:
                            if other_tc.test_case_id == test_case.test_case_id:
                                continue
                            other_pb = other_tc.test_parameters.get("parameter_binding")
                            if other_pb:
                                other_fp = self._compute_fingerprint_from_params(
                                    other_tc.program_id, other_tc.hypothesis_id, other_tc.test_parameters, other_tc.operation_category
                                )
                                if other_fp == fingerprint:
                                    # Duplicate found - create DUPLICATE evidence result
                                    evidence_result = EvidenceResult(
                                        result_id=f"res-{controlled_request.request_id}-{controlled_request.operation_category.value}",
                                        controlled_request_id=controlled_request.request_id,
                                        bounded_plan_id=controlled_request.bounded_plan_id,
                                        program_id=controlled_request.program_id,
                                        operation_category=controlled_request.operation_category,
                                        execution_rationale=controlled_request.execution_rationale,
                                        status=EvidenceResultStatus.DUPLICATE,
                                        status_rationale=f"Duplicate test case fingerprint suppressed: {fingerprint}",
                                        evidence_collected=[],
                                        decision=controlled_request.decision.value,
                                        reviewer=controlled_request.reviewer,
                                        decision_rationale=controlled_request.decision_rationale,
                                        authorization_decision=controlled_request.authorization_decision.value,
                                        authorization_rationale=controlled_request.authorization_rationale,
                                        title=controlled_request.title,
                                        description=controlled_request.description,
                                        category=controlled_request.category,
                                        priority=controlled_request.priority,
                                        rationale=controlled_request.rationale,
                                        evidence_references=[ref.to_dict() for ref in controlled_request.evidence_references],
                                        authorized_scope_summary=controlled_request.authorized_scope_summary,
                                        applicable_restrictions=controlled_request.applicable_restrictions.copy(),
                                        test_parameters=controlled_request.test_parameters.copy(),
                                    )
                                    test_case_evidence_results[test_case.test_case_id] = evidence_result
                                    duplicate_found = True
                                    break
                
                if duplicate_found:
                    continue
                
                # Validate through ControlledExecutionGate (fail-closed)
                validation_result = self.controlled_execution_gate.validate_request(controlled_request)
                if validation_result != ExecutionValidationResult.VALID:
                    # Create blocked EvidenceResult
                    evidence_result = EvidenceResult(
                        result_id=f"res-{controlled_request.request_id}-{controlled_request.operation_category.value}",
                        controlled_request_id=controlled_request.request_id,
                        bounded_plan_id=controlled_request.bounded_plan_id,
                        program_id=controlled_request.program_id,
                        operation_category=controlled_request.operation_category,
                        execution_rationale=controlled_request.execution_rationale,
                        status=EvidenceResultStatus.BLOCKED,
                        status_rationale=f"Validation failed: {validation_result.value}",
                        evidence_collected=[],
                        decision=controlled_request.decision.value,
                        reviewer=controlled_request.reviewer,
                        decision_rationale=controlled_request.decision_rationale,
                        authorization_decision=controlled_request.authorization_decision.value,
                        authorization_rationale=controlled_request.authorization_rationale,
                        title=controlled_request.title,
                        description=controlled_request.description,
                        category=controlled_request.category,
                        priority=controlled_request.priority,
                        rationale=controlled_request.rationale,
                        evidence_references=[ref.to_dict() for ref in controlled_request.evidence_references],
                        authorized_scope_summary=controlled_request.authorized_scope_summary,
                        applicable_restrictions=controlled_request.applicable_restrictions.copy(),
                    )
                    test_case_evidence_results[test_case.test_case_id] = evidence_result
                    continue
                
                # Execute through ControlledEvidenceExecutor (delegates to adapters)
                evidence_result, _ = self.evidence_executor.collect_evidence(controlled_request)
                
                # Ensure test_parameters are preserved for provenance and duplicate detection
                # The executor/adapters may not copy test_parameters, so we add them here
                if not evidence_result.test_parameters and controlled_request.test_parameters:
                    evidence_result = replace(evidence_result, test_parameters=controlled_request.test_parameters.copy())
                
                # Store result mapped by test_case_id
                test_case_evidence_results[test_case.test_case_id] = evidence_result
                
            except ValueError as e:
                # Check if this is a per-test-case approval error - should be BLOCKED not FAILED
                if "approval" in str(e).lower() or "decision" in str(e).lower():
                    # Create blocked EvidenceResult for missing approval
                    evidence_result = EvidenceResult(
                        result_id=f"res-{test_case.test_case_id}-{test_case.operation_category.value}",
                        controlled_request_id=f"req-{test_case.test_case_id}-{test_case.operation_category.value}",
                        bounded_plan_id=workflow.bounded_research_plan.task_id if workflow.bounded_research_plan else "unknown",
                        program_id=workflow.program_id,
                        operation_category=test_case.operation_category,
                        execution_rationale=f"V6.1 security test execution: {test_case.operation_category.value}",
                        status=EvidenceResultStatus.BLOCKED,
                        status_rationale=f"Missing per-test-case approval: {str(e)}",
                        evidence_collected=[],
                        decision=workflow.task_decision.decision.value if workflow.task_decision else "",
                        reviewer=workflow.task_decision.reviewer if workflow.task_decision else "",
                        decision_rationale=workflow.task_decision.rationale if workflow.task_decision else "",
                        authorization_decision=workflow.bounded_research_plan.authorization_decision.value if workflow.bounded_research_plan else "",
                        authorization_rationale=workflow.bounded_research_plan.authorization_rationale if workflow.bounded_research_plan else "",
                        title=test_case.test_objective or "Security test case execution",
                        description=f"Execution of {test_case.operation_category.value} for hypothesis {test_case.hypothesis_id}",
                        category="security_test_execution",
                        priority="medium",
                        rationale=test_case.test_objective,
                        evidence_references=[ref.to_dict() for ref in test_case.evidence_references],
                        authorized_scope_summary=test_case.authorized_scope_summary,
                        applicable_restrictions=test_case.applicable_restrictions.copy(),
                    )
                    test_case_evidence_results[test_case.test_case_id] = evidence_result
                    continue
                
                # Any other ValueError -> FAILED EvidenceResult (fail-closed)
                evidence_result = EvidenceResult(
                    result_id=f"res-{test_case.test_case_id}-error",
                    controlled_request_id=f"req-{test_case.test_case_id}-{test_case.operation_category.value}",
                    bounded_plan_id=workflow.bounded_research_plan.task_id if workflow.bounded_research_plan else "unknown",
                    program_id=workflow.program_id,
                    operation_category=test_case.operation_category,
                    execution_rationale=f"V6.1 security test execution: {test_case.operation_category.value}",
                    status=EvidenceResultStatus.FAILED,
                    status_rationale=f"Execution error: {str(e)}",
                    evidence_collected=[],
                    decision=workflow.task_decision.decision.value if workflow.task_decision else "",
                    reviewer=workflow.task_decision.reviewer if workflow.task_decision else "",
                    decision_rationale=workflow.task_decision.rationale if workflow.task_decision else "",
                    authorization_decision=workflow.bounded_research_plan.authorization_decision.value if workflow.bounded_research_plan else "",
                    authorization_rationale=workflow.bounded_research_plan.authorization_rationale if workflow.bounded_research_plan else "",
                    title=test_case.test_objective or "Security test case execution",
                    description=f"Execution of {test_case.operation_category.value} for hypothesis {test_case.hypothesis_id}",
                    category="security_test_execution",
                    priority="medium",
                    rationale=test_case.test_objective,
                    evidence_references=[ref.to_dict() for ref in test_case.evidence_references],
                    authorized_scope_summary=test_case.authorized_scope_summary,
                    applicable_restrictions=test_case.applicable_restrictions.copy(),
                )
                test_case_evidence_results[test_case.test_case_id] = evidence_result
                
            except Exception as e:
                # Any unexpected error -> FAILED EvidenceResult (fail-closed)
                evidence_result = EvidenceResult(
                    result_id=f"res-{test_case.test_case_id}-error",
                    controlled_request_id=f"req-{test_case.test_case_id}-{test_case.operation_category.value}",
                    bounded_plan_id=workflow.bounded_research_plan.task_id if workflow.bounded_research_plan else "unknown",
                    program_id=workflow.program_id,
                    operation_category=test_case.operation_category,
                    execution_rationale=f"V6.1 security test execution: {test_case.operation_category.value}",
                    status=EvidenceResultStatus.FAILED,
                    status_rationale=f"Execution error: {str(e)}",
                    evidence_collected=[],
                    decision=workflow.task_decision.decision.value if workflow.task_decision else "",
                    reviewer=workflow.task_decision.reviewer if workflow.task_decision else "",
                    decision_rationale=workflow.task_decision.rationale if workflow.task_decision else "",
                    authorization_decision=workflow.bounded_research_plan.authorization_decision.value if workflow.bounded_research_plan else "",
                    authorization_rationale=workflow.bounded_research_plan.authorization_rationale if workflow.bounded_research_plan else "",
                    title=test_case.test_objective or "Security test case execution",
                    description=f"Execution of {test_case.operation_category.value} for hypothesis {test_case.hypothesis_id}",
                    category="security_test_execution",
                    priority="medium",
                    rationale=test_case.test_objective,
                    evidence_references=[ref.to_dict() for ref in test_case.evidence_references],
                    authorized_scope_summary=test_case.authorized_scope_summary,
                    applicable_restrictions=test_case.applicable_restrictions.copy(),
                )
                test_case_evidence_results[test_case.test_case_id] = evidence_result
        
        # Create new workflow with test case evidence results
        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.EVIDENCE_COLLECTED,
            test_case_evidence_results=test_case_evidence_results,
            execution_history=workflow.execution_history + [execution_history_entry, "evidence_collected"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def assess_vulnerabilities(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Assess vulnerability hypotheses from executed test case evidence (V6.2).
        
        This evaluates the EvidenceResults from executed SecurityTestCases against their
        originating VulnerabilityHypotheses to produce deterministic assessments.
        
        Args:
            workflow: The workflow in EVIDENCE_COLLECTED, ASSESSED, or COMPLETED state with test_case_evidence_results
            
        Returns:
            New workflow instance in ASSESSED state with vulnerability_assessments populated
            
        Raises:
            ValueError: If transition is invalid or missing prerequisites
        """
        if workflow.state not in (WorkflowState.EVIDENCE_COLLECTED, WorkflowState.ASSESSED, WorkflowState.COMPLETED):
            raise ValueError(f"Cannot assess vulnerabilities from state {workflow.state}")
        
        if not workflow.test_case_evidence_results:
            raise ValueError("Cannot assess vulnerabilities without test case evidence results")
        
        if not workflow.hypotheses:
            raise ValueError("Cannot assess vulnerabilities without hypotheses")
        
        if not workflow.security_test_cases:
            raise ValueError("Cannot assess vulnerabilities without security test cases")
        
        # Run deterministic assessment engine
        assessments = assess_vulnerabilities(
            hypotheses=workflow.hypotheses,
            test_case_evidence_results=workflow.test_case_evidence_results,
            workflow_security_test_cases=workflow.security_test_cases,
        )
        
        # Create new workflow with assessments - preserve all fields for continued feedback loop
        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.ASSESSED,
            vulnerability_assessments=assessments,
            execution_history=workflow.execution_history + ["vulnerability_assessment_completed"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def generate_evidence_insight(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Generate evidence insight from collected evidence.
        
        Args:
            workflow: The workflow in EVIDENCE_COLLECTED or ASSESSED state
            
        Returns:
            New workflow instance in COMPLETED state
            
        Raises:
            ValueError: If transition is invalid or missing prerequisites
        """
        if workflow.state not in (WorkflowState.EVIDENCE_COLLECTED, WorkflowState.ASSESSED):
            raise ValueError(f"Cannot generate insight from state {workflow.state}")
        
        if not workflow.evidence_result and not workflow.test_case_evidence_results:
            raise ValueError("Cannot generate insight without evidence result")
        
        # Generate evidence insight using the V4.2 layer from the main evidence result
        insights_to_add = []
        
        if workflow.evidence_result:
            evidence_insight = create_evidence_insight(workflow.evidence_result)
            insights_to_add.append(evidence_insight)
        
        # V6.1: Also generate insights from per-test-case evidence results
        # that haven't been processed yet
        if workflow.test_case_evidence_results:
            for tc_id, tc_evidence in workflow.test_case_evidence_results.items():
                # Check if we already have an insight for this evidence result
                existing = any(
                    ei.evidence_result_id == tc_evidence.result_id 
                    for ei in workflow.evidence_insights
                )
                if not existing:
                    tc_insight = create_evidence_insight(tc_evidence)
                    insights_to_add.append(tc_insight)
        
        if not insights_to_add:
            raise ValueError("Cannot generate insight without evidence result")
        
        # Add new insights to the list for V5.10 feedback loop
        updated_evidence_insights = list(workflow.evidence_insights) + insights_to_add
        
        # Move to completed state - preserve all fields for continued feedback loop
        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.COMPLETED,
            evidence_insights=updated_evidence_insights,
            evidence_insight=insights_to_add[-1] if insights_to_add else workflow.evidence_insight,
            execution_history=workflow.execution_history + ["evidence_insight_generated"],
        )

        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def replan_from_evidence(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Transition workflow from COMPLETED to ANALYZED for re-planning with new evidence (V5.10).
        
        This enables the evidence feedback loop: after completing a research cycle and
        generating EvidenceInsight, this method prepares the workflow to re-run the
        intelligence pipeline with the new evidence.
        
        Args:
            workflow: The workflow in COMPLETED state with new evidence insights
            
        Returns:
            New workflow instance in ANALYZED state with updated processed insight tracking
            
        Raises:
            ValueError: If workflow is not in COMPLETED state, no new evidence exists,
                       or evidence belongs to different program
        """
        if workflow.state != WorkflowState.COMPLETED:
            raise ValueError(f"Can only replan from COMPLETED state, not {workflow.state}")
        
        # Find unprocessed evidence insight IDs (deduplicated by insight_id)
        processed_ids = set(workflow.processed_evidence_insight_ids)
        unprocessed_insight_ids = set()
        for ei in workflow.evidence_insights:
            if ei.insight_id not in processed_ids:
                unprocessed_insight_ids.add(ei.insight_id)
        
        if not unprocessed_insight_ids:
            raise ValueError("No new evidence insights to replan from")
        
        # Get the first EvidenceInsight object for each unprocessed insight ID
        new_insights = []
        seen_ids = set()
        for ei in workflow.evidence_insights:
            if ei.insight_id in unprocessed_insight_ids and ei.insight_id not in seen_ids:
                new_insights.append(ei)
                seen_ids.add(ei.insight_id)
        
        # Validate program isolation - all insights must belong to this workflow's program
        for ei in new_insights:
            if ei.program_id != workflow.program_id:
                raise ValueError(
                    f"EvidenceInsight program_id {ei.program_id} does not match "
                    f"workflow program_id {workflow.program_id}"
                )
        
        # Track newly processed insight IDs
        new_processed_ids = workflow.processed_evidence_insight_ids + [
            ei.insight_id for ei in new_insights
        ]
        
        # Create new workflow in ANALYZED state (ready for intelligence generation)
        # Preserve all existing artifacts - we only add new intelligence on top
        new_workflow = self._with_workflow_updates(
            workflow,
            state=WorkflowState.ANALYZED,
            execution_history=workflow.execution_history + ["replan_from_evidence"],
            processed_evidence_insight_ids=new_processed_ids,
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def run_ai_evidence_reasoning(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Run AI reasoning over structured evidence to propose next test (V6.5 Phase 4).
        
        This is the new AI-driven feedback loop that consumes structured evidence
        and produces a NextTestProposal for deterministic validation and conversion
        to SecurityTestCase.
        
        Args:
            workflow: The workflow in COMPLETED or ASSESSED state with evidence insights
            
        Returns:
            New workflow with next_test_proposal populated (if AI proposes one)
            
        Raises:
            ValueError: If workflow state invalid or missing prerequisites
        """
        if workflow.state not in (WorkflowState.COMPLETED, WorkflowState.ASSESSED):
            raise ValueError(f"Cannot run AI reasoning from state {workflow.state}. Must be COMPLETED or ASSESSED.")
        
        if not workflow.evidence_insights:
            raise ValueError("Cannot run AI reasoning without evidence insights")
        
        if not workflow.hypotheses:
            raise ValueError("Cannot run AI reasoning without hypotheses")
        
        if not workflow.security_test_cases:
            raise ValueError("Cannot run AI reasoning without security test cases")
        
        # Create AI reasoning analyst - use the orchestrator's analyst if it has a provider, otherwise create a stub provider
        provider = getattr(self.analyst, 'provider', None)
        if provider is None:
            # Create a stub provider for AI reasoning
            from agent.providers import StubProvider
            provider = StubProvider(name="stub", model="stub-reasoning-analyst", api_key_env="STUB_API_KEY")
        
        print(f"DEBUG: Using provider: {provider}, model: {provider.model}", file=sys.stderr)
        
        ai_analyst = create_evidence_reasoning_analyst(provider=provider)
        print(f"DEBUG: Created AI analyst: {ai_analyst}", file=sys.stderr)
        
        # Prepare data for AI reasoning
        from agent.security_test_case import SecurityTestCase
        from agent.vulnerability_assessment import VulnerabilityAssessment
        
        evidence_insights = workflow.evidence_insights
        hypotheses = workflow.hypotheses
        vulnerability_assessments = list(workflow.vulnerability_assessments.values()) if workflow.vulnerability_assessments else []
        security_test_cases = workflow.security_test_cases
        
        # Get discovered parameters from parameter discovery results
        discovered_parameters = []
        for pdr in workflow.parameter_discovery_results.values():
            discovered_parameters.extend(pdr.discovered_parameters)
        
        # Run AI reasoning
        reasoning_result = ai_analyst.reason_over_evidence(
            program=workflow.program,
            evidence_insights=evidence_insights,
            hypotheses=hypotheses,
            vulnerability_assessments=vulnerability_assessments,
            discovered_parameters=discovered_parameters,
            security_test_cases=security_test_cases,
            parameter_discovery_results=list(workflow.parameter_discovery_results.values()),
            strategies=workflow.strategies,
        )
        
        next_test_proposal = None
        print(f"DEBUG: reasoning_result.is_valid(): {reasoning_result.is_valid()}", file=sys.stderr)
        print(f"DEBUG: reasoning_result.proposal: {reasoning_result.proposal}", file=sys.stderr)
        print(f"DEBUG: reasoning_result.fallback_used: {reasoning_result.fallback_used}", file=sys.stderr)
        print(f"DEBUG: reasoning_result.validation_error: {reasoning_result.validation_error}", file=sys.stderr)
        
        # Accept proposal if it was generated (even if PENDING validation)
        # The validation happens in the workflow
        if reasoning_result.proposal and not reasoning_result.fallback_used:
            # Validate the proposal
            proposal = reasoning_result.proposal
            
            # Find matching hypothesis and strategy
            hypothesis = None
            for h in hypotheses:
                if h.hypothesis_id == proposal.hypothesis_id:
                    hypothesis = h
                    break
            
            strategy = None
            for s in workflow.strategies:
                if s.strategy_id == proposal.strategy_id:
                    strategy = s
                    break
            
            if hypothesis and strategy:
                # Validate proposal
                validator = NextTestProposalValidator(workflow.program)
                
                # Build executed test fingerprints for duplicate detection
                # Use same MD5 format as NextTestProposal.test_fingerprint
                executed_fingerprints = set()
                for tc in security_test_cases:
                    if tc.test_parameters.get("parameter_binding"):
                        pb = tc.test_parameters["parameter_binding"]
                        m = hashlib.md5()
                        m.update(tc.program_id.encode("utf-8"))
                        m.update(tc.hypothesis_id.encode("utf-8"))
                        m.update(pb.get('discovered_parameter_id', '').encode("utf-8"))
                        m.update(tc.test_parameters.get('test_profile', '').encode("utf-8"))
                        m.update(tc.operation_category.value.encode("utf-8"))
                        fp = m.hexdigest()[:32]
                        executed_fingerprints.add(fp)
                
                evidence_results_dict = {er.result_id: er for er in workflow.test_case_evidence_results.values()}
                
                validation_status = validator.validate(
                    proposal=proposal,
                    hypothesis=hypothesis,
                    strategy=strategy,
                    parameter_discovery_results=workflow.parameter_discovery_results,
                    evidence_results=evidence_results_dict,
                    executed_test_fingerprints=executed_fingerprints,
                )
                
                # Create validated proposal
                validated_proposal = NextTestProposal(
                    proposal_id=proposal.proposal_id,
                    program_id=proposal.program_id,
                    hypothesis_id=proposal.hypothesis_id,
                    strategy_id=proposal.strategy_id,
                    parameter_id=proposal.parameter_id,
                    source_evidence_id=proposal.source_evidence_id,
                    requested_test_profile=proposal.requested_test_profile,
                    requested_operation_category=proposal.requested_operation_category,
                    observation_goal=proposal.observation_goal,
                    rationale=proposal.rationale,
                    priority=proposal.priority,
                    uncertainty=proposal.uncertainty,
                    generated_by=proposal.generated_by,
                    generation_timestamp=proposal.generation_timestamp,
                    provenance_notes=proposal.provenance_notes,
                    validation_status=validation_status,
                    validation_rationale=validator._get_validation_rationale(validation_status),
                )
                
                if validation_status == NextTestProposalStatus.VALID:
                    next_test_proposal = validated_proposal
                else:
                    # Store rejected proposal for audit
                    next_test_proposal = validated_proposal
        
        # Create new workflow with AI proposal
        new_workflow = self._with_workflow_updates(
            workflow,
            execution_history=workflow.execution_history + ["ai_evidence_reasoning"],
            next_test_proposal=next_test_proposal,
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def convert_ai_proposal_to_test_case(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Convert a validated AI NextTestProposal to a SecurityTestCase and add to workflow.
        
        This is the deterministic bridge that enables the AI feedback loop:
        AI proposes -> Validation -> SecurityTestCase -> Human Approval -> Execution -> Evidence -> Assessment -> AI reasons again
        
        Args:
            workflow: The workflow in COMPLETED or ASSESSED state with a VALID next_test_proposal
            
        Returns:
            New workflow with the SecurityTestCase added to security_test_cases
            
        Raises:
            ValueError: If no valid proposal exists, or prerequisites missing
        """
        # Get state value for error message (without enum class prefix)
        state_value = workflow.state.value if hasattr(workflow.state, 'value') else str(workflow.state)
        if workflow.state not in (WorkflowState.COMPLETED, WorkflowState.ASSESSED):
            raise ValueError(f"Cannot convert AI proposal from state {state_value}. Must be COMPLETED or ASSESSED.")
        
        if not workflow.next_test_proposal:
            raise ValueError("No AI proposal to convert")
        
        proposal = workflow.next_test_proposal
        if proposal.validation_status != NextTestProposalStatus.VALID:
            raise ValueError(f"Cannot convert invalid proposal: {proposal.validation_status.value} - {proposal.validation_rationale}")
        
        # Check loop budget
        if workflow.ai_reasoning_iteration >= workflow.max_ai_reasoning_iterations:
            raise ValueError(f"AI reasoning iteration limit reached: {workflow.ai_reasoning_iteration}/{workflow.max_ai_reasoning_iterations}")
        
        # Find matching hypothesis and strategy
        hypothesis = None
        for h in workflow.hypotheses:
            if h.hypothesis_id == proposal.hypothesis_id:
                hypothesis = h
                break
        
        strategy = None
        for s in workflow.strategies:
            if s.strategy_id == proposal.strategy_id:
                strategy = s
                break
        
        if not hypothesis:
            raise ValueError(f"Hypothesis {proposal.hypothesis_id} not found in workflow")
        
        if not strategy:
            raise ValueError(f"Strategy {proposal.strategy_id} not found in workflow")
        
        # Require task_decision = APPROVED for human-in-the-loop (check first)
        if not workflow.task_decision or workflow.task_decision.decision != DecisionType.APPROVED:
            raise ValueError("Cannot convert AI proposal without human approval")
        
        # Require bounded_research_plan for authorization provenance
        if not workflow.bounded_research_plan:
            raise ValueError("Cannot convert AI proposal without bounded research plan")
        
        # Require authorization = AUTHORIZED
        if workflow.bounded_research_plan.authorization_decision != AuthorizationDecision.AUTHORIZED:
            raise ValueError("Cannot convert AI proposal without successful authorization")
        
        # Build evidence references from provenance chain
        evidence_references = []
        if workflow.bounded_research_plan.evidence_references:
            evidence_references.extend(workflow.bounded_research_plan.evidence_references)
        if workflow.controlled_research_request and workflow.controlled_research_request.evidence_references:
            evidence_references.extend(workflow.controlled_research_request.evidence_references)
        
        # Get authorized scope and restrictions from bounded plan
        authorized_scope_summary = workflow.bounded_research_plan.authorized_scope_summary
        applicable_restrictions = workflow.bounded_research_plan.applicable_restrictions
        
        # Get evidence_result_id if available
        evidence_result_id = workflow.evidence_result.result_id if workflow.evidence_result else None
        
        # Convert proposal to SecurityTestCase using deterministic bridge
        test_case = proposal_to_security_test_case(
            proposal=proposal,
            hypothesis=hypothesis,
            strategy=strategy,
            parameter_discovery_results=workflow.parameter_discovery_results,
            evidence_results={er.result_id: er for er in workflow.test_case_evidence_results.values()},
            authorized_scope_summary=authorized_scope_summary,
            applicable_restrictions=applicable_restrictions,
            evidence_references=evidence_references,
            evidence_result_id=evidence_result_id,
        )
        
        # Only add if VALID
        if test_case.validation_status != TestCaseValidationStatus.VALID:
            raise ValueError(f"Generated test case failed validation: {test_case.validation_status.value} - {test_case.validation_rationale}")
        
        # Check for duplicate test case (by test_fingerprint)
        new_fingerprint = proposal.test_fingerprint
        for existing_tc in workflow.security_test_cases:
            if existing_tc.test_parameters.get("parameter_binding"):
                pb = existing_tc.test_parameters["parameter_binding"]
                # Use same fingerprint computation as NextTestProposal.test_fingerprint (sequential updates, no separators)
                # observation_goal is NOT included - same parameter/profile = duplicate
                m = hashlib.md5()
                m.update(existing_tc.program_id.encode("utf-8"))
                m.update(existing_tc.hypothesis_id.encode("utf-8"))
                m.update(pb.get('discovered_parameter_id', '').encode("utf-8"))
                m.update(existing_tc.test_parameters.get('test_profile', '').encode("utf-8"))
                m.update(existing_tc.operation_category.value.encode("utf-8"))
                existing_fp = m.hexdigest()[:32]
                if existing_fp == new_fingerprint:
                    raise ValueError(f"Duplicate test case would be created (same fingerprint): {new_fingerprint}")
        
        # Add to security_test_cases
        updated_test_cases = list(workflow.security_test_cases) + [test_case]
        
        # Increment iteration counter
        new_iteration = workflow.ai_reasoning_iteration + 1
        
        # Create new workflow with the AI-generated test case added
        # Note: Per-test-case approval is required at execution time via approve_security_test_case()
        new_workflow = self._with_workflow_updates(
            workflow,
            security_test_cases=updated_test_cases,
            execution_history=workflow.execution_history + ["ai_proposal_converted_to_test_case"],
            ai_reasoning_iteration=new_iteration,
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow

    def run_ai_feedback_loop_iteration(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Run one complete iteration of the AI feedback loop.
        
        This method orchestrates the full cycle:
        1. Run AI reasoning over evidence to produce NextTestProposal
        2. Convert valid proposal to SecurityTestCase
        3. Return workflow ready for human approval/authorization/execution
        
        The caller must then:
        - Request approval for the new test case(s)
        - Generate bounded research plan (authorization)
        - Execute test cases
        - Assess vulnerabilities
        - Generate evidence insight
        - Call this method again for next iteration
        
        Args:
            workflow: The workflow in COMPLETED or ASSESSED state
            
        Returns:
            Workflow after AI reasoning and proposal conversion (if valid proposal generated)
        """
        # Step 1: Run AI reasoning
        workflow = self.run_ai_evidence_reasoning(workflow)
        
        # Step 2: If valid proposal generated, convert to test case
        if workflow.next_test_proposal and workflow.next_test_proposal.validation_status == NextTestProposalStatus.VALID:
            workflow = self.convert_ai_proposal_to_test_case(workflow)
        
        return workflow

    def derive_evidence_bound_research(
        self,
        workflow: ResearchWorkflow,
        *,
        active_context: "ActiveContext",
        sources: tuple,
        snapshot_store: "SnapshotStore",
        observed_link_store: "ObservedLinkStore",
        scope_validator: Any,
        operation_id: str,
        semantic_artifacts: tuple = (),
        summary_store: Any = None,
        binding_store: Any = None,
    ) -> ResearchWorkflow:
        """Derive unmet evidence needs through the application-level boundary.

        This is the single production entry point into the passive research
        chain.  The orchestrator supplies the pinned context and retained stores
        and records the boundary's result; it cannot synthesize a context, and
        the boundary never receives the workflow or any execution handle.

        The result records evidence requirements only.  It authorizes nothing,
        creates no task, and cannot reach the Phase 31 execution path.
        """
        from agent.research_loop_boundary import (
            derive_evidence_bound_research as _derive,
        )
        from agent.offline_research_presentation import ActiveContext  # noqa: F401
        from agent.offline_snapshots import SnapshotStore  # noqa: F401
        from agent.observed_links import ObservedLinkStore  # noqa: F401
        result = _derive(
            active_context=active_context,
            program_id=workflow.program_id,
            sources=sources,
            snapshot_store=snapshot_store,
            observed_link_store=observed_link_store,
            scope_validator=scope_validator,
            operation_id=operation_id,
            semantic_artifacts=semantic_artifacts,
            summary_store=summary_store,
            binding_store=binding_store,
        )
        return self._with_workflow_updates(
            workflow,
            evidence_bound_research=asdict(result),
            execution_history=workflow.execution_history
            + ["evidence_bound_research_derived"],
        )

    def generate_vulnerability_intelligence(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Generate vulnerability candidates and hypotheses (V5.0-V5.5).
        
        This runs the intelligence pipeline after analysis or after re-planning
        with new evidence (V5.10 feedback loop).
        
        Args:
            workflow: The workflow in CREATED, ANALYZED, or COMPLETED state (with analysis_result)
            
        Returns:
            New workflow instance with hypotheses populated
        """
        # Accept COMPLETED state for V5.10 re-planning feedback loop
        if workflow.state not in [WorkflowState.CREATED, WorkflowState.ANALYZED, WorkflowState.COMPLETED]:
            raise ValueError(f"Cannot generate intelligence from state {workflow.state}")
        
        if not workflow.analysis_result:
            raise ValueError("Cannot generate intelligence without analysis result")
        
        # Import intelligence layers (local import to avoid circular dependencies)
        from agent.vulnerability_intelligence import VulnerabilityIntelligence
        from agent.vulnerability_pattern_intelligence import VulnerabilityPatternIntelligence
        from agent.evidence_correlation import EvidenceCorrelationIntelligence
        from agent.vulnerability_hypothesis import VulnerabilityHypothesisIntelligence
        
        # Determine which evidence insights to process (unprocessed ones for re-planning)
        if workflow.state == WorkflowState.COMPLETED:
            # V5.10: Process only new evidence insights not yet processed
            new_insights = [
                ei for ei in workflow.evidence_insights
                if ei.insight_id not in workflow.processed_evidence_insight_ids
            ]
        else:
            # Initial planning or re-planning: no new evidence insights to process
            new_insights = []
        
        # Use evidence_result for correlation whenever available (not just COMPLETED state)
        # This ensures deterministic hypotheses across re-planning cycles
        evidence_result_for_correlation = workflow.evidence_result
        
        # Generate candidates from analysis result AND new evidence insights
        vuln_intel = VulnerabilityIntelligence()
        candidates = vuln_intel.generate_candidates(
            program=workflow.program,
            evidence_result=evidence_result_for_correlation,
            evidence_insights=new_insights if new_insights else None,
            analysis_result=workflow.analysis_result,
            researcher_brief=None
        )
        
        # Pattern matching
        pattern_intel = VulnerabilityPatternIntelligence()
        pattern_matches = []
        for candidate in candidates:
            matches = pattern_intel.analyze_vulnerability_candidate(candidate)
            pattern_matches.extend(matches)
        
        # Evidence correlation (use evidence_result if available from completed execution)
        correlation_intel = EvidenceCorrelationIntelligence()
        # The engine joins a candidate's supporting_evidence strings against
        # evidence_collected of each EvidenceResult, so it needs the result
        # objects themselves -- passing the collected strings makes the join
        # match nothing, and passing candidates as ``program`` leaves
        # vulnerability_candidates at its empty default so no finding can form.
        evidence_results_for_correlation = (
            [evidence_result_for_correlation]
            if evidence_result_for_correlation else [])
        correlated_findings = correlation_intel.correlate_evidence(
            workflow.program,
            evidence_results=evidence_results_for_correlation,
            vulnerability_candidates=candidates,
        )
        
        # Hypothesis formation
        hypothesis_intel = VulnerabilityHypothesisIntelligence()
        hypotheses = hypothesis_intel.form_hypotheses(
            program=workflow.program,
            vulnerability_candidates=candidates,
            pattern_matches=pattern_matches,
            correlated_findings=correlated_findings
        )
        
        # Update workflow with intelligence artifacts
        new_workflow = self._with_workflow_updates(
            workflow,
            hypotheses=hypotheses,
            execution_history=workflow.execution_history + ["vulnerability_intelligence_generated"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def generate_reasoning_intelligence(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Generate reasoning insights (V5.7).
        
        Args:
            workflow: Workflow with hypotheses
            
        Returns:
            New workflow with reasoning insights
        """
        if not workflow.hypotheses:
            raise ValueError("Cannot generate reasoning without hypotheses")
        
        from agent.vulnerability_knowledge import VulnerabilityReasoningEngine
        
        reasoning_engine = VulnerabilityReasoningEngine()
        all_reasoning_insights = []
        
        # Generate reasoning for each hypothesis
        for hypothesis in workflow.hypotheses:
            insights = reasoning_engine.reason_about_evidence(
                program=workflow.program,
                vulnerability_hypothesis=hypothesis,
            )
            all_reasoning_insights.extend(insights)
        
        # Also reason about evidence insights
        for ei in workflow.evidence_insights:
            insights = reasoning_engine.reason_about_evidence(
                program=workflow.program,
                evidence_insight=ei,
            )
            all_reasoning_insights.extend(insights)
        
        new_workflow = self._with_workflow_updates(
            workflow,
            reasoning_insights=all_reasoning_insights,
            execution_history=workflow.execution_history + ["reasoning_intelligence_generated"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def generate_research_strategies(
        self,
        workflow: ResearchWorkflow
    ) -> ResearchWorkflow:
        """Generate research strategies from hypotheses and insights (V5.8).
        
        Args:
            workflow: Workflow with hypotheses and reasoning insights
            
        Returns:
            New workflow with strategies populated
        """
        if not workflow.hypotheses:
            raise ValueError("Cannot generate strategies without hypotheses")
        
        all_strategies = []
        
        for hypothesis in workflow.hypotheses:
            # Find related reasoning insights
            related_reasoning = [
                ri for ri in workflow.reasoning_insights
                if hypothesis.hypothesis_id in str(ri.source_references)
            ]
            
            # Generate strategies for this hypothesis
            strategies = self.research_strategy_intelligence.generate_strategies(
                program=workflow.program,
                vulnerability_hypothesis=hypothesis,
                reasoning_insight=related_reasoning[0] if related_reasoning else None,
                evidence_insight=workflow.evidence_insights[0] if workflow.evidence_insights else None,
                correlated_finding=None,  # Would need correlation layer
            )
            all_strategies.extend(strategies)
        
        new_workflow = self._with_workflow_updates(
            workflow,
            strategies=all_strategies,
            execution_history=workflow.execution_history + ["research_strategies_generated"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def generate_security_test_cases(self, workflow: ResearchWorkflow) -> ResearchWorkflow:
        """Generate SecurityTestCase artifacts from workflow intelligence (V6.0).
        
        This method creates bounded security test case specifications from the
        vulnerability hypotheses, research strategies, and tasks in the workflow.
        It does NOT execute tests, authorize tasks, or transition workflow state.
        
        Valid states for generation: APPROVED, EXECUTING, EVIDENCE_COLLECTED, COMPLETED
        (must have passed human approval and authorization gates)
        
        Args:
            workflow: The workflow with intelligence artifacts
            
        Returns:
            New workflow instance with security_test_cases populated
            
        Raises:
            ValueError: If workflow is in invalid state or missing required artifacts
        """
        # Validate workflow state - must have passed approval and authorization
        valid_states = [
            WorkflowState.APPROVED,
            WorkflowState.EXECUTING,
            WorkflowState.EVIDENCE_COLLECTED,
            WorkflowState.COMPLETED,
        ]
        if workflow.state not in valid_states:
            raise ValueError(
                f"Cannot generate security test cases from state {workflow.state}. "
                f"Must be one of: {[s.value for s in valid_states]}"
            )
        
        # Must have hypotheses
        if not workflow.hypotheses:
            raise ValueError("Cannot generate security test cases without hypotheses")
        
        # Must have bounded_research_plan (proves authorization passed)
        if not workflow.bounded_research_plan:
            raise ValueError("Cannot generate security test cases without bounded research plan")
        
        # Must have authorization decision = AUTHORIZED
        if workflow.bounded_research_plan.authorization_decision.value != "authorized":
            raise ValueError("Cannot generate security test cases without successful authorization")
        
        # Must have task_decision = APPROVED
        if not workflow.task_decision or workflow.task_decision.decision.value != "approved":
            raise ValueError("Cannot generate security test cases without human approval")
        
        # Initialize security test generator
        generator = SecurityTestGenerator()
        
        # Collect evidence references from provenance chain
        evidence_references = []
        if workflow.bounded_research_plan.evidence_references:
            evidence_references.extend(workflow.bounded_research_plan.evidence_references)
        if workflow.controlled_research_request and workflow.controlled_research_request.evidence_references:
            evidence_references.extend(workflow.controlled_research_request.evidence_references)
        
        # Get authorized scope and restrictions from bounded plan
        authorized_scope_summary = workflow.bounded_research_plan.authorized_scope_summary
        applicable_restrictions = workflow.bounded_research_plan.applicable_restrictions
        
        # Generate test cases for each hypothesis
        all_test_cases = []
        for hypothesis in workflow.hypotheses:
            # Find related strategy
            strategy = None
            for s in workflow.strategies:
                if s.hypothesis_id == hypothesis.hypothesis_id:
                    strategy = s
                    break
            
            # Find related task
            task = None
            for t in workflow.research_tasks:
                # Match by evidence references linking to strategy/hypothesis
                for ref in t.evidence_references:
                    if ref.source_field == "research_strategy" and strategy and ref.source_value == strategy.strategy_id:
                        task = t
                        break
                    if ref.source_field == "vulnerability_hypothesis" and ref.source_value == hypothesis.hypothesis_id:
                        task = t
                        break
                if task:
                    break
            
            # Get evidence_result_id if available
            evidence_result_id = workflow.evidence_result.result_id if workflow.evidence_result else None
            
            # Generate test cases
            test_cases = generator.generate_test_cases(
                hypothesis=hypothesis,
                strategy=strategy,
                reasoning_insights=workflow.reasoning_insights,
                task=task,
                evidence_result_id=evidence_result_id,
                authorized_scope_summary=authorized_scope_summary,
                applicable_restrictions=applicable_restrictions,
                evidence_references=evidence_references,
                parameter_discovery_results=workflow.parameter_discovery_results,
            )
            
            # Only keep VALID test cases
            valid_cases = [tc for tc in test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
            all_test_cases.extend(valid_cases)
        
        # Create new workflow with security test cases
        new_workflow = self._with_workflow_updates(
            workflow,
            security_test_cases=all_test_cases,
            execution_history=workflow.execution_history + ["security_test_cases_generated"],
        )
        
        self._workflow_instances[new_workflow.workflow_id] = new_workflow
        return new_workflow
    
    def get_workflow(self, workflow_id: str) -> Optional[ResearchWorkflow]:
        """Get a workflow by its ID.
        
        Args:
            workflow_id: The workflow ID to look up
            
        Returns:
            ResearchWorkflow if found, None otherwise
        """
        return self._workflow_instances.get(workflow_id)
    
    def reset_tracking(self) -> None:
        """Reset workflow tracking (for testing purposes)."""
        self._workflow_instances.clear()
    
    def persist_workflow(self, workflow: ResearchWorkflow) -> None:
        """Persist a workflow to the internal tracking dictionary.
        
        This is a minimal in-memory persistence for the orchestrator instance.
        For durable persistence across process restarts, use WorkflowRepository.
        
        Args:
            workflow: The workflow to persist
        """
        self._workflow_instances[workflow.workflow_id] = workflow
    
    def load_workflow(self, workflow_id: str) -> Optional[ResearchWorkflow]:
        """Load a workflow from the internal tracking dictionary.
        
        Args:
            workflow_id: The workflow ID to load
            
        Returns:
            ResearchWorkflow if found, None otherwise
        """
        return self._workflow_instances.get(workflow_id)
    
    def list_workflows(self) -> List[ResearchWorkflow]:
        """List all workflows in the internal tracking dictionary.
        
        Returns:
            List of all tracked workflows
        """
        return list(self._workflow_instances.values())
    
    def load_workflow_from_dict(self, data: dict) -> ResearchWorkflow:
        """Load a workflow from a dictionary representation.
        
        This reconstructs a complete ResearchWorkflow from persisted data
        and adds it to the internal tracking dictionary.
        
        Args:
            data: Dictionary representation from ResearchWorkflow.to_dict()
            
        Returns:
            Fully reconstructed ResearchWorkflow instance
            
        Raises:
            ValueError: If data is malformed or invalid
        """
        workflow = ResearchWorkflow.from_dict(data)
        self._workflow_instances[workflow.workflow_id] = workflow
        return workflow
    
    def load_workflow_from_json(self, json_str: str) -> ResearchWorkflow:
        """Load a workflow from a JSON string representation.
        
        Args:
            json_str: JSON string from ResearchWorkflow.to_json()
            
        Returns:
            Fully reconstructed ResearchWorkflow instance
            
        Raises:
            ValueError: If JSON is malformed or data is invalid
        """
        workflow = ResearchWorkflow.from_json(json_str)
        self._workflow_instances[workflow.workflow_id] = workflow
        return workflow


# Convenience function for creating and running a complete workflow
def run_research_workflow(
    program: Program,
    *,
    generate_recommendation: bool = True,
    run_analysis: bool = True,
    auto_approve: bool = False,
    auto_authorize: bool = False
) -> ResearchWorkflow:
    """Convenience function to run a complete research workflow.
    
    Args:
        program: The bug bounty program to research
        generate_recommendation: Whether to generate a recommendation
        run_analysis: Whether to run AI analysis
        auto_approve: Whether to automatically approve tasks (for testing)
        auto_authorize: Whether to automatically authorize tasks (for testing)
        
    Returns:
        Completed ResearchWorkflow
    """
    from ingestion.transport import PROVENANCE_TOKEN_FACTORY
    
    orchestrator = WorkflowOrchestrator()
    
    # Create workflow with provenance token for execution authorization
    workflow = orchestrator.create_workflow(
        program,
        generate_recommendation=generate_recommendation,
        run_analysis=run_analysis,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "run-research-workflow")
    )
    
    # Plan research tasks
    workflow = orchestrator.plan_research_tasks(workflow)
    
    # Move to awaiting approval
    workflow = orchestrator.await_human_approval(workflow)
    
    # If auto-approve, simulate human approval on first task
    if auto_approve and workflow.research_tasks:
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=workflow.research_tasks[0].task_id,
            decision=DecisionType.APPROVED,
            reviewer="auto-tester",
            rationale="Auto-approved for testing"
        )
        
        # If auto-authorize, proceed through authorization and execution
        if auto_authorize and workflow.state == WorkflowState.APPROVED:
            workflow = orchestrator.authorize_task(workflow)
            if workflow.state == WorkflowState.EXECUTING:
                workflow = orchestrator.execute_controlled_research(workflow)
                if workflow.state == WorkflowState.EVIDENCE_COLLECTED:
                    workflow = orchestrator.generate_evidence_insight(workflow)
    
    return workflow
