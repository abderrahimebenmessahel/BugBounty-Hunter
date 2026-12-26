"""Research task approval and authorization gate for BugBounty-Hunter.

This layer provides the safety boundary between research task proposals
and authorized bounded research plans. It ensures that:
1. Human approval is explicit and required
2. Authorization validation is independent and fail-closed
3. No automatic approval bypasses human decision or authorization checks
4. Bounded research plans contain only pre-authorized, in-scope information
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from agent.research_planning import ResearchTask, EvidenceReference, EvidenceType
from models.program import Program
from models.scope import Scope, ScopeRestriction, AssetType
from scope_validator import ScopeValidator, AuthorizationResult
# ProvenanceToken imported locally to avoid circular import
# from ingestion.transport import ProvenanceToken


class DecisionType(str, Enum):
    """Types of review decisions that can be made on a research task."""
    APPROVED = "approved"
    REJECTED = "rejected"


class AuthorizationDecision(str, Enum):
    """Results of authorization validation."""
    AUTHORIZED = "authorized"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class ResearchTaskDecision:
    """Records the explicit human decision on a research task proposal.
    
    This represents an application-level human decision that is required
    before authorization validation can occur. ResearchTask objects themselves
    remain immutable proposals.
    """
    task_id: str
    decision: DecisionType
    reviewer: str  # Identifier of the human reviewer
    rationale: str = ""  # Explanation for the decision
    
    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "decision": self.decision.value,
            "reviewer": self.reviewer,
            "rationale": self.rationale,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ResearchTaskDecision":
        """Reconstruct ResearchTaskDecision from dictionary."""
        if not isinstance(data, dict):
            raise ValueError("ResearchTaskDecision data must be a dictionary")
        return cls(
            task_id=data["task_id"],
            decision=DecisionType(data["decision"]),
            reviewer=data["reviewer"],
            rationale=data.get("rationale", ""),
        )


@dataclass(frozen=True)
class AuthorizationGate:
    """Fail-closed authorization gate that validates research tasks against scope.
    
    This gate must be passed after human approval but before any bounded
    research plan can be generated. It uses the existing ScopeValidator
    to ensure fail-closed behavior.
    """
    scope_validator: ScopeValidator
    
    def authorize(self, program: Program, research_task: ResearchTask,
                  provenance_token=None) -> AuthorizationDecision:
        """Authorize a research task based on program scope and restrictions.
        
        Args:
            program: The bug bounty program being researched
            research_task: The research task to authorize (should be human-approved)
            
        Returns:
            AUTHORIZED if the task is within scope and restrictions,
            BLOCKED otherwise (fail-closed)
        """
        # A task is never portable between programs.  Reject before loading
        # any scope so an otherwise matching hostname cannot cross a program
        # boundary.
        if research_task.program_id != program.program_id:
            return AuthorizationDecision.BLOCKED

        # Evidence is program-bound provenance, not merely free-form text.
        # Enforce this before extracting a hostname so a matching asset from a
        # different program cannot be relabeled by a local task.
        if any(not isinstance(ref, EvidenceReference)
               or ref.program_id != research_task.program_id
               for ref in research_task.evidence_references):
            return AuthorizationDecision.BLOCKED

        # Target-facing tasks require the existing immutable transport trust
        # root at authorization time. A caller-supplied analyst label cannot
        # substitute for it; ControlledExecutionGate verifies the same root
        # again immediately before transport.
        if getattr(research_task.operation_category, "value", "") in {
                "http_head_check", "http_get_evidence_check"}:
            from ingestion.transport import ProvenanceClassification, ProvenanceToken
            if (not isinstance(provenance_token, ProvenanceToken)
                    or provenance_token.classification
                    is not ProvenanceClassification.EXECUTION_AUTHORIZED):
                return AuthorizationDecision.BLOCKED

        # If program has no scope, we cannot authorize anything
        if not program.scope:
            return AuthorizationDecision.BLOCKED
            
        # Load program scope into validator
        self.scope_validator.load_scope(program.scope)
            
        # Check if the research task proposes to investigate out-of-scope assets
        # We do this by examining the task's description, title, and rationale
        # for mentions of specific assets that might be out-of-scope
        
        # Extract potential asset references from the task
        potential_assets = self._extract_potential_assets(research_task)
        
        # Validate each potential asset against the scope
        for asset in potential_assets:
            auth_result = self.scope_validator.validate(program.program_id, asset)
            if auth_result != AuthorizationResult.AUTHORIZED:
                # Fail closed: if any referenced asset is not authorized, block the task
                return AuthorizationDecision.BLOCKED
                
        # Check if task violates any explicit restrictions
        if self._violates_restrictions(program, research_task):
            return AuthorizationDecision.BLOCKED
            
        return AuthorizationDecision.AUTHORIZED
    
    def create_bounded_plan(
        self,
        program: Program,
        research_task: ResearchTask,
        task_decision: ResearchTaskDecision,
        authorization_decision: AuthorizationDecision,
        provenance_token: "Optional[ProvenanceToken]" = None,
    ) -> BoundedResearchPlan:
        """Create a BoundedResearchPlan from authorized task and decision.
        
        Args:
            program: The bug bounty program
            research_task: The research task that was approved
            task_decision: The human approval decision
            authorization_decision: The authorization decision from authorize()
            provenance_token: Provenance token from the workflow
            
        Returns:
            BoundedResearchPlan with all provenance preserved
        """
        if authorization_decision != AuthorizationDecision.AUTHORIZED:
            raise ValueError("Cannot create bounded plan from unauthorized task")
        
        # Derive authorized scope summary
        authorized_scope_summary = self._derive_authorized_scope_summary(program)
        applicable_restrictions = self._derive_applicable_restrictions(program)
        
        return BoundedResearchPlan(
            task_id=research_task.task_id,
            program_id=program.program_id,
            decision=task_decision.decision,
            reviewer=task_decision.reviewer,
            decision_rationale=task_decision.rationale,
            authorization_decision=authorization_decision,
            authorization_rationale="Within scope and restrictions",
            title=research_task.title,
            description=research_task.description,
            category=research_task.category.value,
            priority=research_task.priority.value,
            rationale=research_task.rationale,
            operation_category="",
            evidence_references=research_task.evidence_references,
            authorized_scope_summary=authorized_scope_summary,
            applicable_restrictions=applicable_restrictions,
            provenance_token=provenance_token,
        )
    
    def _derive_authorized_scope_summary(self, program: Program) -> str:
        """Derive authorized scope summary from program scope."""
        if not program or not program.scope or not program.scope.in_scope:
            return ""
        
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
            parts.append(f"domains: {', '.join(domains)}")
        if urls:
            parts.append(f"urls: {', '.join(urls)}")
        if others:
            parts.append(', '.join(others))
        
        return '; '.join(parts)
    
    def _derive_applicable_restrictions(self, program: Program) -> List[str]:
        """Derive applicable restrictions from program."""
        restrictions = list(program.restrictions) if program.restrictions else []
        if program.scope and program.scope.restrictions:
            restrictions.extend([r.value for r in program.scope.restrictions])
        return list(set(restrictions))  # Deduplicate
    
    def _extract_potential_assets(self, research_task: ResearchTask) -> List[str]:
        """Extract potential asset references from a research task.
        
        This is a simplified implementation that looks for common asset patterns
        in the task's title, description, and rationale. In a more sophisticated
        system, this might use NLP or structured task definitions.
        """
        assets = []
        
        # Combine all text fields where assets might be mentioned
        text_to_search = f"{research_task.title} {research_task.description} {research_task.rationale}".lower()
        
        # Look for domain-like patterns (this is simplistic but safe for the scope of V3.7)
        # In practice, we would want more robust asset extraction based on the task's evidence
        import re
        domain_pattern = r'[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9](?:\.[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9]+)+'
        potential_domains = re.findall(domain_pattern, text_to_search)
        assets.extend(potential_domains)
        
        # Also check evidence references for asset information
        for evidence in research_task.evidence_references:
            # If evidence contains asset-like information, extract it
            if evidence.evidence_type in [EvidenceType.SOURCE_FACT, EvidenceType.DERIVED_OBSERVATION]:
                # Simple extraction - in practice this would be more sophisticated
                if '.' in evidence.source_value and ' ' not in evidence.source_value:
                    # Reuse the canonical HackerOne root-URL normalization
                    # contract. Only an HTTP(S) root URL may become its
                    # hostname; paths, ports, queries, fragments, malformed
                    # URLs, and URL-shaped wildcards retain their original
                    # value and fail closed at ScopeValidator.
                    try:
                        # Local import avoids the existing agent/ingestion
                        # initialization cycle while still reusing the one
                        # canonical normalizer at the decision point.
                        from ingestion.hackerone_scope_adapter import normalize_hackerone_scope_asset
                        normalized, _ = normalize_hackerone_scope_asset(
                            evidence.source_value, AssetType.URL)
                    except ValueError:
                        normalized = evidence.source_value
                    assets.append(normalized)

        return list(set(assets))  # Remove duplicates
        
    def _violates_restrictions(self, program: Program, research_task: ResearchTask) -> bool:
        """Check if a research task violates any explicit program restrictions.
        
        Args:
            program: The bug bounty program
            research_task: The research task to check
            
        Returns:
            True if the task violates restrictions, False otherwise
        """
        # Check program-level restrictions
        text_to_search = f"{research_task.title} {research_task.description} {research_task.rationale}".lower()
        
        # Check for violations of common restriction types
        restriction_keywords = {
            'ddos': ['ddos', 'distributed denial of service', 'flood'],
            'rate_limited': ['rate limit', 'rate limited', 'throttle'],
            'social_engineering': ['social engineering', 'phishing', 'pretext'],
            'physical_access': ['physical access', 'break in', 'tailgating'],
        }
        
        for restriction in program.restrictions:
            restriction_lower = restriction.lower()
            # Check if the restriction is a known type that we can detect violations for
            for restriction_type, keywords in restriction_keywords.items():
                if restriction_type in restriction_lower:
                    # If this restriction type is in effect, check if task violates it
                    for keyword in keywords:
                        if keyword in text_to_search:
                            return True
                            
        # Check scope-specific restrictions
        if program.scope:
            for restriction in program.scope.restrictions:
                restriction_lower = restriction.value.lower()
                # Similar check for scope restrictions
                for restriction_type, keywords in restriction_keywords.items():
                    if restriction_type in restriction_lower:
                        for keyword in keywords:
                            if keyword in text_to_search:
                                return True
                                
        return False


@dataclass(frozen=True)
class BoundedResearchPlan:
    """A bounded research plan that has passed both human approval and authorization validation.
    
    This represents the output of the V3.7 gate: a research proposal that has been
    explicitly approved by a human AND validated against program scope and restrictions.
    It contains only information that was already present in the input data.
    """
    # Core identifiers
    task_id: str
    program_id: str
    
    # Human decision information
    decision: DecisionType
    reviewer: str
    decision_rationale: str
    
    # Authorization information
    authorization_decision: AuthorizationDecision
    authorization_rationale: str
    
    # Research task information (copied from the original, immutable task)
    title: str
    description: str
    category: str  # Using string to avoid import complications in frozen dataclass
    priority: str
    rationale: str
    operation_category: str = ""  # Operation category from the task
    
    # Evidence and provenance
    evidence_references: List[EvidenceReference] = field(default_factory=list)
    
    # Bounded scope information - only what was explicitly authorized
    authorized_scope_summary: str = ""
    applicable_restrictions: List[str] = field(default_factory=list)
    
    # Provenance tracking - propagated from ResearchWorkflow
    provenance_token: "Optional[ProvenanceToken]" = None
    
    def to_dict(self) -> dict:
        # Local import to avoid circular import
        from ingestion.transport import ProvenanceToken
        return {
            "task_id": self.task_id,
            "program_id": self.program_id,
            "decision": self.decision.value,
            "reviewer": self.reviewer,
            "decision_rationale": self.decision_rationale,
            "authorization_decision": self.authorization_decision.value,
            "authorization_rationale": self.authorization_rationale,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "priority": self.priority,
            "rationale": self.rationale,
            "operation_category": self.operation_category,
            "evidence_references": [ref.to_dict() for ref in self.evidence_references],
            "authorized_scope_summary": self.authorized_scope_summary,
            "applicable_restrictions": self.applicable_restrictions,
            "provenance_token": {
                "transport_type": self.provenance_token.transport_type,
                "classification": self.provenance_token.classification.value,
                "timestamp": self.provenance_token.timestamp,
                "request_id": self.provenance_token.request_id,
            } if self.provenance_token else None,
        }
        
    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
