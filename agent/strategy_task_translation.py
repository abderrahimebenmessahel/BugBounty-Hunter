"""Strategy-to-Task Translation layer for BugBounty-Hunter V5.9.

This layer translates ResearchStrategy (V5.8 output) into bounded ResearchTask
proposals that can enter the existing security-controlled pipeline.

The translator:
1. Takes ResearchStrategy objects as primary input
2. Validates strategy/program/hypothesis relationships
3. Preserves provenance chain: Task → Strategy → Hypothesis → Evidence
4. Generates bounded ResearchTask objects with appropriate operation_category
5. Never invents assets, URLs, endpoints, parameters, or evidence
6. Fail-closed: returns empty list when safe grounded task cannot be produced
7. Deterministic: same input produces same output
8. Does NOT execute operations — only produces proposals
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Optional, Set

from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import (
    ResearchTask,
    ResearchTaskCategory,
    ResearchTaskPriority,
    ResearchTaskStatus,
    EvidenceReference,
    EvidenceType,
)
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.evidence_intelligence import EvidenceInsight
from agent.vulnerability_knowledge import ReasoningInsight
from models.program import Program


@dataclass(frozen=True)
class StrategyTaskTranslator:
    """Translates ResearchStrategy into bounded ResearchTask proposals.
    
    This is a stateless, deterministic translation component. It does not
    execute operations, make network requests, or perform authorization.
    """

    def translate(
        self,
        program: Program,
        strategies: List["ResearchStrategy"],
        hypotheses: List[VulnerabilityHypothesis],
        evidence_insights: List[EvidenceInsight],
        reasoning_insights: Optional[List[ReasoningInsight]] = None,
        bootstrap_evidence_references: Optional[List[EvidenceReference]] = None,
    ) -> List[ResearchTask]:
        """Translate research strategies into bounded research tasks.
        
        Args:
            program: The bug bounty program being researched
            strategies: Research strategies from V5.8
            hypotheses: Vulnerability hypotheses that strategies are based on
            evidence_insights: Evidence insights supporting the hypotheses
            reasoning_insights: Optional reasoning insights for additional context
            bootstrap_evidence_references: Optional bootstrap evidence references
                with source_field="http_body" from HTTP_GET_EVIDENCE_CHECK execution
                (Phase 15D.4). These are included in the provenance chain for
                PARAMETER_DISCOVERY tasks.
            
        Returns:
            List of ResearchTask objects (may be empty). All tasks are in
            PROPOSED status and require human approval before execution.
        """
        if not strategies:
            return []
        
        if not program or not program.program_id:
            return []
        
        # Validate all strategies belong to this program
        for strategy in strategies:
            if strategy.program_id != program.program_id:
                return []
        
        # Build lookup maps
        hypotheses_by_id = {h.hypothesis_id: h for h in hypotheses if h.program_id == program.program_id}
        evidence_by_id = {self._evidence_insight_key(ei): ei for ei in evidence_insights if ei.program_id == program.program_id}
        reasoning_by_id = {ri.insight_id: ri for ri in (reasoning_insights or []) if getattr(ri, 'program_id', program.program_id) == program.program_id}
        
        # Prepare bootstrap evidence (default to empty list)
        bootstrap_evidence = bootstrap_evidence_references or []
        
        tasks = []
        
        # Sort strategies for deterministic ordering
        sorted_strategies = sorted(strategies, key=lambda s: s.strategy_id)
        
        for idx, strategy in enumerate(sorted_strategies):
            # Validate strategy has a valid hypothesis
            hypothesis = hypotheses_by_id.get(strategy.hypothesis_id)
            if not hypothesis:
                continue  # Skip strategies without valid hypothesis (fail-closed)
            
            # Check hypothesis belongs to same program
            if hypothesis.program_id != program.program_id:
                continue
            
            # Check sufficient grounding
            if not self._has_sufficient_grounding(strategy, hypothesis, evidence_insights, reasoning_insights):
                continue
            
            # Determine operation category
            operation_category = self._determine_operation_category(
                strategy, hypothesis, evidence_insights, bootstrap_evidence
            )
            
            # Determine task category from hypothesis and strategy
            task_category = self._determine_task_category(hypothesis, strategy)
            
            # Map priority
            task_priority = self._map_priority(strategy.priority)
            
            # Build evidence references (provenance chain) - include bootstrap evidence
            evidence_references = self._build_evidence_references(
                strategy, hypothesis, evidence_insights, reasoning_insights, bootstrap_evidence
            )
            
            # Generate deterministic task ID
            task_id = self._generate_task_id(strategy, idx)
            
            # Build task title and description from strategy
            title = self._generate_title(strategy)
            description = self._generate_description(strategy, hypothesis)
            rationale = strategy.reasoning
            
            # Build prerequisites and restrictions
            prerequisites = self._build_prerequisites(strategy, hypothesis, operation_category)
            restrictions = self._build_restrictions(hypothesis, evidence_insights)
            
            task = ResearchTask(
                task_id=task_id,
                program_id=program.program_id,
                title=title,
                description=description,
                category=task_category,
                priority=task_priority,
                rationale=rationale,
                prerequisites=prerequisites,
                restrictions=restrictions,
                status=ResearchTaskStatus.PROPOSED,  # Enforced by ResearchTask.__post_init__
                evidence_references=evidence_references,
                operation_category=operation_category,
            )
            
            tasks.append(task)
        
        return tasks
    
    def _has_sufficient_grounding(
        self,
        strategy: "ResearchStrategy",
        hypothesis: VulnerabilityHypothesis,
        evidence_insights: List[EvidenceInsight],
        reasoning_insights: Optional[List[ReasoningInsight]],
    ) -> bool:
        """Check if strategy has sufficient grounding to produce a bounded task.
        
        Fail-closed: requires at least some supporting evidence or insights.
        """
        # Strategy must have supporting references
        if not strategy.supporting_references:
            return False
        
        # Hypothesis must have some supporting evidence or candidate references
        has_hypothesis_evidence = (
            len(hypothesis.supporting_evidence) > 0 or
            len(hypothesis.candidate_references) > 0 or
            len(hypothesis.pattern_references) > 0 or
            len(hypothesis.correlated_finding_references) > 0
        )
        
        # At least one evidence insight or reasoning insight should be available
        has_insights = len(evidence_insights) > 0 or len(reasoning_insights or []) > 0
        
        return has_hypothesis_evidence or has_insights
    
    def _determine_operation_category(
        self,
        strategy: "ResearchStrategy",
        hypothesis: VulnerabilityHypothesis,
        evidence_insights: List[EvidenceInsight],
        bootstrap_evidence_references: Optional[List[EvidenceReference]] = None,
    ) -> ControlledOperationCategory:
        """Determine the appropriate operation category for the task.
        
        Only proposes HTTP_HEAD_CHECK when:
        1. Strategy focus or hypothesis category indicates header/cookie/disclosure checking
        2. URL evidence reference is available in the provenance chain
        
        Proposes PARAMETER_DISCOVERY when:
        1. Bootstrap evidence with source_field="http_body" is available
        2. Hypothesis category suggests parameter-based vulnerability (SQLi, XSS, etc.)
        
        Otherwise defaults to LOCAL_VALIDATION (safe, no network).
        """
        # Check for bootstrap http_body evidence first (highest priority for parameter discovery)
        bootstrap_evidence = bootstrap_evidence_references or []
        has_http_body = any(
            ref.evidence_type == EvidenceType.SOURCE_FACT and ref.source_field == "http_body"
            for ref in bootstrap_evidence
        )
        
        # Check if strategy/hypothesis suggests parameter discovery
        param_discovery_keywords = [
            "parameter", "input", "form", "query", "sql", "sqli", "injection",
            "xss", "cross-site", "script", "payload", "fuzz", "test"
        ]
        
        focus_lower = strategy.recommended_focus.lower()
        objective_lower = strategy.objective.lower()
        
        suggests_param_discovery = any(
            kw in focus_lower or kw in objective_lower
            for kw in param_discovery_keywords
        )
        
        # Also check hypothesis category for parameter-based vulnerabilities
        category = hypothesis.category
        if category in (VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR, 
                        VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
                        VulnerabilityCategory.SQL_INJECTION,
                        VulnerabilityCategory.CROSS_SITE_SCRIPTING,
                        VulnerabilityCategory.COMMAND_INJECTION,
                        VulnerabilityCategory.PATH_TRAVERSAL):
            suggests_param_discovery = True
        
        if has_http_body and suggests_param_discovery:
            return ControlledOperationCategory.PARAMETER_DISCOVERY
        
        # Check if strategy focus suggests HTTP HEAD check
        http_head_keywords = [
            "header", "cookie", "disclosure", "information disclosure",
            "security header", "http header", "server header"
        ]
        
        suggests_http_head = any(
            kw in focus_lower or kw in objective_lower
            for kw in http_head_keywords
        )
        
        # Also check hypothesis category
        if category in (VulnerabilityCategory.MISSING_SECURITY_HEADER, VulnerabilityCategory.INFORMATION_DISCLOSURE):
            suggests_http_head = True
        
        if not suggests_http_head:
            return ControlledOperationCategory.LOCAL_VALIDATION
        
        # Check if URL evidence reference is available
        # We need EvidenceType.SOURCE_FACT with source_field="url" in the evidence chain
        if not self._has_url_evidence(hypothesis, evidence_insights):
            # Cannot safely do HTTP HEAD without a known URL
            return ControlledOperationCategory.LOCAL_VALIDATION
        
        return ControlledOperationCategory.HTTP_HEAD_CHECK
    
    def _has_url_evidence(
        self,
        hypothesis: VulnerabilityHypothesis,
        evidence_insights: List[EvidenceInsight],
    ) -> bool:
        """Check if URL evidence is available in the provenance chain."""
        # Check hypothesis supporting evidence for URLs
        for evidence in hypothesis.supporting_evidence:
            if isinstance(evidence, str) and ("http://" in evidence or "https://" in evidence):
                return True
        
        # Check evidence insights for URL in their evidence field
        for ei in evidence_insights:
            for evidence in ei.evidence:
                if isinstance(evidence, str) and ("http://" in evidence or "https://" in evidence):
                    return True
        
        return False
    
    def _determine_task_category(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: "ResearchStrategy",
    ) -> ResearchTaskCategory:
        """Map hypothesis category and strategy focus to ResearchTaskCategory."""
        category_map = {
            VulnerabilityCategory.MISSING_SECURITY_HEADER: ResearchTaskCategory.OBSERVATION_VALIDATION,
            VulnerabilityCategory.INFORMATION_DISCLOSURE: ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION,
            VulnerabilityCategory.POTENTIAL_XSS_INDICATOR: ResearchTaskCategory.OBSERVATION_VALIDATION,
            VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR: ResearchTaskCategory.OBSERVATION_VALIDATION,
        }
        
        # Check strategy focus for more specific mapping
        focus_lower = strategy.recommended_focus.lower()
        if "authentication" in focus_lower or "authorization" in focus_lower:
            return ResearchTaskCategory.AUTHENTICATION_REVIEW
        elif "scope" in focus_lower:
            return ResearchTaskCategory.WEB_SCOPE_REVIEW
        
        return category_map.get(hypothesis.category, ResearchTaskCategory.OBSERVATION_VALIDATION)
    
    def _map_priority(self, priority: PriorityLevel) -> ResearchTaskPriority:
        """Map PriorityLevel to ResearchTaskPriority."""
        mapping = {
            PriorityLevel.HIGH: ResearchTaskPriority.CRITICAL,
            PriorityLevel.MEDIUM: ResearchTaskPriority.HIGH,
            PriorityLevel.LOW: ResearchTaskPriority.MEDIUM,
        }
        return mapping.get(priority, ResearchTaskPriority.MEDIUM)
    
    def _generate_task_id(self, strategy: "ResearchStrategy", index: int) -> str:
        """Generate deterministic task ID from strategy and index."""
        content = f"{strategy.strategy_id}:{strategy.recommended_focus}:{index}"
        return hashlib.md5(content.encode("utf-8")).hexdigest()[:16]
    
    def _generate_title(self, strategy: "ResearchStrategy") -> str:
        """Generate task title from strategy objective."""
        # Use objective as base, truncate if needed
        title = strategy.objective
        if len(title) > 100:
            title = title[:97] + "..."
        return title
    
    def _generate_description(self, strategy: "ResearchStrategy", hypothesis: VulnerabilityHypothesis) -> str:
        """Generate task description from strategy and hypothesis."""
        parts = [
            f"Strategy: {strategy.objective}",
            f"Focus: {strategy.recommended_focus}",
            f"Hypothesis: {hypothesis.title} ({hypothesis.hypothesis_id[:8]})",
        ]
        if strategy.required_observations:
            parts.append(f"Required observations: {', '.join(strategy.required_observations[:3])}")
        return " | ".join(parts)
    
    def _build_prerequisites(
        self,
        strategy: "ResearchStrategy",
        hypothesis: VulnerabilityHypothesis,
        operation_category: ControlledOperationCategory,
    ) -> List[str]:
        """Build prerequisites list for the task."""
        prereqs = []
        
        if operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK:
            prereqs.append("Valid URL evidence reference with http/https scheme")
            prereqs.append("Target URL within authorized scope")
        
        if strategy.missing_information:
            prereqs.append(f"Resolve missing information: {', '.join(strategy.missing_information[:2])}")
        
        # Add hypothesis-specific prerequisites
        if hypothesis.category == VulnerabilityCategory.MISSING_SECURITY_HEADER:
            prereqs.append("Access to target endpoints for header inspection")
        elif hypothesis.category == VulnerabilityCategory.INFORMATION_DISCLOSURE:
            prereqs.append("Ability to observe response headers and content")
        
        return prereqs
    
    def _build_restrictions(
        self,
        hypothesis: VulnerabilityHypothesis,
        evidence_insights: List[EvidenceInsight],
    ) -> List[str]:
        """Build restrictions list for the task."""
        restrictions = []
        
        # Add restrictions from hypothesis supporting evidence context
        # This is a simplified version - in practice would come from program scope
        restrictions.append("Must remain within authorized program scope")
        restrictions.append("No automated scanning or exploitation")
        restrictions.append("Human approval required before execution")
        
        return restrictions
    
    def _build_evidence_references(
        self,
        strategy: "ResearchStrategy",
        hypothesis: VulnerabilityHypothesis,
        evidence_insights: List[EvidenceInsight],
        reasoning_insights: Optional[List[ReasoningInsight]],
        bootstrap_evidence_references: Optional[List[EvidenceReference]] = None,
    ) -> List[EvidenceReference]:
        """Build evidence references preserving provenance chain.
        
        Args:
            strategy: The research strategy
            hypothesis: The vulnerability hypothesis
            evidence_insights: Evidence insights
            reasoning_insights: Optional reasoning insights
            bootstrap_evidence_references: Optional bootstrap evidence references
                with source_field="http_body" from HTTP_GET_EVIDENCE_CHECK execution
                (Phase 15D.4). These are included in the provenance chain for
                PARAMETER_DISCOVERY tasks.
        """
        refs = []
        
        # Strategy reference
        refs.append(EvidenceReference(
            evidence_type=EvidenceType.DERIVED_OBSERVATION,
            source_field="research_strategy",
            source_value=strategy.strategy_id,
            program_id=strategy.program_id,
            analyst_type="strategy_task_translator",
        ))
        
        # Hypothesis reference
        refs.append(EvidenceReference(
            evidence_type=EvidenceType.DERIVED_OBSERVATION,
            source_field="vulnerability_hypothesis",
            source_value=hypothesis.hypothesis_id,
            program_id=hypothesis.program_id,
            analyst_type="strategy_task_translator",
        ))
        
        # Hypothesis supporting evidence references
        for ev in hypothesis.supporting_evidence[:5]:  # Limit to avoid bloat
            if ev and isinstance(ev, str):
                refs.append(EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="hypothesis_supporting_evidence",
                    source_value=ev[:200],  # Truncate long evidence
                    program_id=hypothesis.program_id,
                    analyst_type="strategy_task_translator",
                ))
        
        # Evidence insight references
        for ei in evidence_insights[:3]:
            refs.append(EvidenceReference(
                evidence_type=EvidenceType.DERIVED_OBSERVATION,
                source_field="evidence_insight",
                source_value=self._evidence_insight_key(ei),
                program_id=ei.program_id,
                analyst_type="strategy_task_translator",
            ))
        
        # Reasoning insight references
        for ri in (reasoning_insights or [])[:3]:
            refs.append(EvidenceReference(
                evidence_type=EvidenceType.DERIVED_OBSERVATION,
                source_field="reasoning_insight",
                source_value=ri.insight_id,
                program_id=getattr(ri, 'program_id', hypothesis.program_id),
                analyst_type="strategy_task_translator",
            ))
        
        # Phase 15D.4: Include bootstrap evidence references in provenance chain
        # These have source_field="http_body" and evidence_type=SOURCE_FACT
        # enabling ParameterDiscoveryAdapter to consume them
        bootstrap_evidence = bootstrap_evidence_references or []
        for ref in bootstrap_evidence:
            # Validate bootstrap evidence reference structure
            if ref.evidence_type == EvidenceType.SOURCE_FACT and ref.source_field == "http_body":
                # Ensure program_id matches
                if ref.program_id == strategy.program_id:
                    refs.append(EvidenceReference(
                        evidence_type=ref.evidence_type,
                        source_field=ref.source_field,
                        source_value=ref.source_value,
                        program_id=ref.program_id,
                        analyst_type="strategy_task_translator",
                    ))
        
        # Deduplicate while preserving order
        seen: Set[tuple] = set()
        unique_refs = []
        for ref in refs:
            key = (ref.evidence_type, ref.source_field, ref.source_value)
            if key not in seen:
                seen.add(key)
                unique_refs.append(ref)
        
        return unique_refs
    
    def _evidence_insight_key(self, insight: EvidenceInsight) -> str:
        """Generate a stable key for an EvidenceInsight."""
        import json
        insight_dict = insight.to_dict()
        json_str = json.dumps(insight_dict, sort_keys=True)
        return hashlib.md5(json_str.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def create_bootstrap_evidence_task(
        program: Program,
        target_url: str,
        hypothesis: Optional[VulnerabilityHypothesis] = None,
        rationale: str = "Bootstrap evidence collection for parameter discovery",
    ) -> ResearchTask:
        """Create a single bootstrap HTTP_GET_EVIDENCE_CHECK task for explicit target.
        
        This is the MINIMAL bootstrap evidence stage entry point. It produces exactly one
        ResearchTask with operation_category=HTTP_GET_EVIDENCE_CHECK for an explicitly
        selected in-scope asset. This task must go through the full approval/authorization
        pipeline (human approval → authorization → controlled execution).
        
        Args:
            program: The bug bounty program (must have valid program_id and scope)
            target_url: Explicitly selected target URL (must be in program scope)
            hypothesis: Optional hypothesis providing context for why this URL was selected
            rationale: Human-readable explanation for this bootstrap task
            
        Returns:
            ResearchTask in PROPOSED status with operation_category=HTTP_GET_EVIDENCE_CHECK
            
        Raises:
            ValueError: If program is invalid, URL is empty, or program_id missing
        """
        if not program or not program.program_id:
            raise ValueError("Valid program with program_id required for bootstrap task")
        
        if not target_url or not isinstance(target_url, str):
            raise ValueError("Non-empty target_url string required for bootstrap task")
        
        if not target_url.lower().startswith(('http://', 'https://')):
            raise ValueError("target_url must use http or https scheme")
        
        # Generate deterministic task ID
        content = f"bootstrap:{program.program_id}:{target_url}"
        task_id = hashlib.md5(content.encode("utf-8")).hexdigest()[:16]
        
        # Build evidence references - include URL as SOURCE_FACT
        evidence_references = [
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value=target_url,
                program_id=program.program_id,
                analyst_type="bootstrap_task_producer",
            ),
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="asset",
                source_value=target_url,
                program_id=program.program_id,
                analyst_type="bootstrap_task_producer",
            ),
        ]
        
        # Add hypothesis reference if provided
        if hypothesis:
            if hypothesis.program_id != program.program_id:
                raise ValueError("Hypothesis must belong to the same program")
            evidence_references.append(EvidenceReference(
                evidence_type=EvidenceType.DERIVED_OBSERVATION,
                source_field="vulnerability_hypothesis",
                source_value=hypothesis.hypothesis_id,
                program_id=hypothesis.program_id,
                analyst_type="bootstrap_task_producer",
            ))
        
        # Build prerequisites - explicit and bounded
        prerequisites = [
            "Valid URL evidence reference with http/https scheme",
            "Target URL within authorized program scope",
            "Human approval required before execution",
            "Single HTTP GET only - no redirects, no retries, no crawling",
        ]
        
        # Build restrictions - fail-closed
        restrictions = [
            "Must remain within authorized program scope",
            "No automated scanning or exploitation",
            "Human approval required before execution",
            "Maximum one HTTP GET request per approved task",
            "No redirects, no retries, no recursive link following",
            "No automatic asset expansion or enumeration",
        ]
        
        # Generate title and description
        title = f"Bootstrap evidence collection: {target_url}"
        description = f"{rationale} | Target: {target_url}"
        
        task = ResearchTask(
            task_id=task_id,
            program_id=program.program_id,
            title=title,
            description=description,
            category=ResearchTaskCategory.OBSERVATION_VALIDATION,
            priority=ResearchTaskPriority.HIGH,
            rationale=rationale,
            prerequisites=prerequisites,
            restrictions=restrictions,
            status=ResearchTaskStatus.PROPOSED,  # Enforced by ResearchTask.__post_init__
            evidence_references=evidence_references,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        )
        
        return task


# Forward reference for type hint
from agent.research_strategy import ResearchStrategy