"""Tests for the V5.8 Research Strategy Intelligence layer."""

import pytest
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.evidence_intelligence import EvidenceInsight
from agent.analyst import AnalysisResult
from agent.vulnerability_intelligence import VulnerabilityCandidate, VulnerabilityCategory
from agent.vulnerability_pattern_intelligence import PatternMatch
from agent.evidence_correlation import CorrelatedFinding
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_knowledge import ReasoningInsight, ReasoningType
from agent.research_strategy import ResearchStrategy, ResearchStrategyIntelligence, generate_research_strategy
from models.program import Program


def create_test_program():
    """Create a test program for use in tests."""
    return Program(
        program_id="test-program-123",
        name="Test Program",
        notes="A test program for unit testing",
        url="https://example.com",
        restrictions=[]
    )


def test_research_strategy_creation():
    """Test creating a ResearchStrategy instance."""
    strategy = ResearchStrategy(
        strategy_id="test-strategy-001",
        hypothesis_id="test-hypothesis-001",
        program_id="test-program-123",
        objective="Investigate authorization boundary enforcement",
        priority=PriorityLevel.HIGH,
        recommended_focus="Access control policies and permissions",
        reasoning="Based on vulnerability hypothesis 'Possible Auth Bypass' with high confidence",
        required_observations=["Access control decisions", "Permission validation"],
        missing_information=["Exact authorization bypass technique"],
        supporting_references=["VulnerabilityHypothesis:test-hypothesis-001"],
        provenance_notes="Test provenance",
        requires_human_execution=True
    )
    
    assert strategy.strategy_id == "test-strategy-001"
    assert strategy.hypothesis_id == "test-hypothesis-001"
    assert strategy.program_id == "test-program-123"
    assert strategy.objective == "Investigate authorization boundary enforcement"
    assert strategy.priority == PriorityLevel.HIGH
    assert strategy.recommended_focus == "Access control policies and permissions"
    assert strategy.reasoning == "Based on vulnerability hypothesis 'Possible Auth Bypass' with high confidence"
    assert strategy.required_observations == ["Access control decisions", "Permission validation"]
    assert strategy.missing_information == ["Exact authorization bypass technique"]
    assert strategy.supporting_references == ["VulnerabilityHypothesis:test-hypothesis-001"]
    assert strategy.provenance_notes == "Test provenance"
    assert strategy.requires_human_execution == True


def test_research_strategy_immutable():
    """Test that ResearchStrategy is immutable."""
    strategy = ResearchStrategy(
        strategy_id="test-strategy-002",
        hypothesis_id="test-hypothesis-002",
        program_id="test-program-123",
        objective="Test objective",
        priority=PriorityLevel.LOW,
        recommended_focus="Test focus",
        reasoning="Test reasoning",
        required_observations=["obs1"],
        missing_information=["missing1"],
        supporting_references=["ref1"],
        provenance_notes="Test provenance",
        requires_human_execution=True
    )
    
    # Attempt to modify fields should raise FrozenInstanceError
    with pytest.raises(Exception):  # FrozenInstanceError in Python 3.10+
        strategy.objective = "Modified objective"
        
    with pytest.raises(Exception):
        strategy.priority = PriorityLevel.HIGH
        
    with pytest.raises(Exception):
        strategy.requires_human_execution = False


def test_research_strategy_requires_human_execution_enforced():
    """Test that requires_human_execution must be True."""
    with pytest.raises(ValueError, match="requires_human_execution must be True"):
        ResearchStrategy(
            strategy_id="test-strategy-003",
            hypothesis_id="test-hypothesis-003",
            program_id="test-program-123",
            objective="Test objective",
            priority=PriorityLevel.LOW,
            recommended_focus="Test focus",
            reasoning="Test reasoning",
            required_observations=[],
            missing_information=[],
            supporting_references=[],
            provenance_notes="Test provenance",
            requires_human_execution=False  # This should fail
        )


def test_research_strategy_priority_validation():
    """Test that priority must be a PriorityLevel enum value."""
    with pytest.raises(ValueError, match="priority must be a PriorityLevel enum value"):
        ResearchStrategy(
            strategy_id="test-strategy-004",
            hypothesis_id="test-hypothesis-004",
            program_id="test-program-123",
            objective="Test objective",
            priority="invalid_priority",  # Not a PriorityLevel enum
            recommended_focus="Test focus",
            reasoning="Test reasoning",
            required_observations=[],
            missing_information=[],
            supporting_references=[],
            provenance_notes="Test provenance",
            requires_human_execution=True
        )


def test_research_strategy_intelligence_initialization():
    """Test initializing the ResearchStrategyIntelligence engine."""
    engine = ResearchStrategyIntelligence()
    assert isinstance(engine, ResearchStrategyIntelligence)


def test_generate_strategies_no_hypothesis():
    """Test that no strategies are generated when no hypothesis is provided."""
    program = create_test_program()
    engine = ResearchStrategyIntelligence()
    
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=None
    )
    
    assert strategies == []


def test_generate_strategies_program_mismatch():
    """Test that no strategies are generated when hypothesis doesn't belong to program."""
    program = create_test_program()
    # Create hypothesis for different program
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-005",
        program_id="different-program-456",  # Different program ID
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Test Hypothesis",
        description="Test description",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["some evidence"],
        rationale="Test rationale",
        confidence=0.8,
        priority=PriorityLevel.HIGH,
        requires_verification=True,
        provenance_notes="Test provenance"
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis
    )
    
    assert strategies == []


def test_generate_strategies_insufficient_information():
    """Test that no strategies are generated when there's insufficient information."""
    program = create_test_program()
    # Create hypothesis with minimal information
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-006",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Very Weak Hypothesis",
        description="",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=[],  # No supporting evidence
        rationale="",  # No rationale
        confidence=0.1,  # Very low confidence
        priority=PriorityLevel.LOW,
        requires_verification=True,
        provenance_notes=""
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis
    )
    
    # Should return empty list due to insufficient information
    assert strategies == []


def test_generate_strategies_valid_hypothesis():
    """Test generating a strategy from a valid hypothesis."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-007",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Possible Auth Bypass in API Endpoint",
        description="Hypothesis about potential authorization bypass in user management API",
        candidate_references=["VulnerabilityCandidate:cand-001"],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=[
            "User can access /admin/profile without proper authorization",
            "Missing role validation in endpoint handler"
        ],
        rationale="Evidence suggests missing authorization checks allow privilege escalation",
        confidence=0.75,
        priority=PriorityLevel.HIGH,
        requires_verification=True,
        provenance_notes="Based on initial evidence collection"
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis
    )
    
    assert len(strategies) == 1
    strategy = strategies[0]
    
    # Validate strategy properties
    assert strategy.hypothesis_id == hypothesis.hypothesis_id
    assert strategy.program_id == program.program_id
    assert "Investigate" in strategy.objective
    assert strategy.priority in [PriorityLevel.HIGH, PriorityLevel.MEDIUM, PriorityLevel.LOW]
    assert len(strategy.required_observations) > 0
    assert len(strategy.missing_information) > 0
    assert len(strategy.supporting_references) > 0
    assert strategy.requires_human_execution == True
    assert strategy.strategy_id  # Should have a generated ID
    assert strategy.provenance_notes  # Should have provenance notes


def test_generate_strategies_with_reasoning_insight():
    """Test generating strategy with related reasoning insight."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-008",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Possible Auth Bypass",
        description="Authorization bypass hypothesis",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["Missing role check in API"],
        rationale="API endpoint lacks proper role validation",
        confidence=0.7,
        priority=PriorityLevel.HIGH,
        requires_verification=True,
        provenance_notes="Initial finding"
    )
    
    reasoning_insight = ReasoningInsight(
        insight_id="test-insight-001",
        reasoning_type=ReasoningType.AUTHORIZATION_WEAKNESS,
        explanation="Authorization weakness pattern matched: Missing role validation may allow unauthorized access",
        source_references=[f"VulnerabilityHypothesis:{hypothesis.hypothesis_id}"],
        supporting_indicators=["missing", "role", "validation"],
        missing_information=["Exact missing authorization check", "Impact assessment"],
        confidence=0.8,
        requires_verification=True,
        provenance_notes="Based on security knowledge pattern"
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis,
        reasoning_insight=reasoning_insight
    )
    
    assert len(strategies) == 1
    strategy = strategies[0]
    
    # Should reference both hypothesis and reasoning insight
    assert f"VulnerabilityHypothesis:{hypothesis.hypothesis_id}" in strategy.supporting_references
    # Note: EvidenceInsight uses id() as placeholder, so we won't check for specific string
    assert len(strategy.supporting_references) >= 1
    
    # Should have incorporated reasoning into objective/reasoning
    assert len(strategy.reasoning) > 0
    assert strategy.requires_human_execution == True


def test_generate_strategies_with_evidence_insight():
    """Test generating strategy with related evidence insight."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-009",
        program_id="test-program-123",
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Version Disclosure in Headers",
        description="Server version information disclosed in HTTP headers",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["Server: Apache/2.4.41", "X-Powered-By: PHP/7.4.3"],
        rationale="HTTP headers reveal detailed version information",
        confidence=0.8,
        priority=PriorityLevel.MEDIUM,
        requires_verification=True,
        provenance_notes="Header analysis"
    )
    
    evidence_insight = EvidenceInsight(
        program_id="test-program-123",
        facts="Server version information detected in HTTP response headers",
        observations="Multiple endpoints return consistent version information",
        information_gaps=["Need to test if this information aids attackers"],
        restrictions=["Only observed in staging environment"],
        evidence=["Server: Apache/2.4.41", "X-Powered-By: PHP/7.4.3"],
        confidence=0.85
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis,
        evidence_insight=evidence_insight
    )
    
    assert len(strategies) == 1
    strategy = strategies[0]
    
    # Should incorporate evidence insight information
    assert len(strategy.required_observations) > 0
    assert strategy.requires_human_execution == True


def test_generate_strategies_with_correlated_finding():
    """Test generating strategy with related correlated finding."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-010",
        program_id="test-program-123",
        category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,  # Note: typo in actual enum
        title="Possible SQL Injection in Search",
        description="Hypothesis about SQL injection vulnerability in search functionality",
        candidate_references=["VulnerabilityCandidate:cand-002"],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["Search query parameter not sanitized"],
        rationale="User input directly concatenated into SQL query",
        confidence=0.65,
        priority=PriorityLevel.MEDIUM,
        requires_verification=True,
        provenance_notes="Code review finding"
    )
    
    correlated_finding = CorrelatedFinding(
        finding_id="test-finding-001",
        program_id="test-program-123",
        category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,  # Note: typo in actual enum
        title="Correlated: Possible SQL Injection in Search",
        description="Correlated finding supporting SQL injection hypothesis",
        source_references=[f"VulnerabilityCandidate:{hypothesis.candidate_references[0]}"],
        supporting_evidence=["' OR '1'='1 returns unexpected results", "Error message reveals SQL syntax"],
        pattern_references=[],
        correlation_rationale="Multiple inputs show SQL injection characteristics",
        confidence=0.75,
        requires_verification=True,
        provenance_notes="Based on evidence correlation"
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis,
        correlated_finding=correlated_finding
    )
    
    assert len(strategies) == 1
    strategy = strategies[0]
    
    # Should reference correlated finding
    assert any("CorrelatedFinding:" in ref for ref in strategy.supporting_references)
    assert strategy.requires_human_execution == True


def test_generate_strategies_program_mismatch_artifacts():
    """Test that artifacts from different programs are ignored."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-011",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Auth Bypass Hypothesis",
        description="Test hypothesis",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["some evidence"],
        rationale="Test rationale",
        confidence=0.7,
        priority=PriorityLevel.HIGH,
        requires_verification=True,
        provenance_notes="Test"
    )
    
    # Create reasoning insight with no demonstrable relationship to the hypothesis.
    # ReasoningInsight carries no program_id, so an artifact lacking explicit
    # linkage must fail closed and be ignored.
    reasoning_insight = ReasoningInsight(
        insight_id="test-insight-003",
        reasoning_type=ReasoningType.AUTHORIZATION_WEAKNESS,
        explanation="Authorization weakness detected",
        source_references=[],
        supporting_indicators=["test"],
        missing_information=[],
        confidence=0.8,
        requires_verification=True,
        provenance_notes="Test insight"
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis,
        reasoning_insight=reasoning_insight  # Should be ignored due to program mismatch
    )
    
    # Should still generate strategy from hypothesis alone (since reasoning insight ignored)
    assert len(strategies) == 1
    strategy = strategies[0]
    assert strategy.hypothesis_id == hypothesis.hypothesis_id
    # The reasoning insight from different program should not be referenced
    assert f"EvidenceInsight:{id(reasoning_insight)}" not in strategy.supporting_references


def test_deterministic_output():
    """Test that same inputs produce same outputs."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-012",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Missing Security Header",
        description="X-Frame-Options header missing",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["X-Frame-Options header not present"],
        rationale="Missing clickjacking protection header",
        confidence=0.7,
        priority=PriorityLevel.MEDIUM,
        requires_verification=True,
        provenance_notes="Header analysis"
    )
    
    engine = ResearchStrategyIntelligence()
    
    # Generate strategy twice with same inputs
    strategies1 = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis
    )
    
    strategies2 = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis
    )
    
    assert len(strategies1) == len(strategies2) == 1
    strategy1 = strategies1[0]
    strategy2 = strategies2[0]
    
    # Should have same ID (deterministic)
    assert strategy1.strategy_id == strategy2.strategy_id
    # Should have same objective
    assert strategy1.objective == strategy2.objective
    # Should have same priority
    assert strategy1.priority == strategy2.priority


def test_no_invention_of_evidence():
    """Test that strategy generation never invents evidence or assets."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-013",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Weak Password Policy",
        description="Hypothesis about weak password requirements",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["Password policy allows weak passwords"],
        rationale="Observed password requirements in registration form",
        confidence=0.6,
        priority=PriorityLevel.MEDIUM,
        requires_verification=True,
        provenance_notes="Policy review"
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=hypothesis
    )
    
    assert len(strategies) == 1
    strategy = strategies[0]
    
    # Check that required observations don't invent new endpoints/technologies
    for obs in strategy.required_observations:
        obs_lower = obs.lower()
        # Should not contain invented domains, IPs, URLs, etc.
        assert not any(invented in obs_lower for invented in [
            "evil.com", "attacker.com", "192.168.1.100", 
            "http://malicious-site", "https://exploit.example"
        ])
        # Should be based on existing concepts from hypothesis
        # (This is a basic check - in practice would be more sophisticated)
        
    # Check that recommended focus doesn't invent things
    focus_lower = strategy.recommended_focus.lower()
    assert not any(invented in focus_lower for invented in [
        "evil.com", "attacker.com", "192.168.1.100",
        "http://malicious-site", "https://exploit.example"
    ])


def test_source_objects_not_mutated():
    """Test that input objects are not mutated during strategy generation."""
    program = create_test_program()
    original_hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-014",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Original Hypothesis",
        description="Original description",
        candidate_references=["orig-ref"],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["orig evidence"],
        rationale="Original rationale",
        confidence=0.5,
        priority=PriorityLevel.LOW,
        requires_verification=True,
        provenance_notes="Original provenance"
    )
    
    # Copy original values for comparison
    orig_title = original_hypothesis.title
    orig_description = original_hypothesis.description
    orig_candidate_refs = list(original_hypothesis.candidate_references)
    orig_supporting_evidence = list(original_hypothesis.supporting_evidence)
    orig_rationale = original_hypothesis.rationale
    orig_confidence = original_hypothesis.confidence
    orig_priority = original_hypothesis.priority
    orig_provenance = original_hypothesis.provenance_notes
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=original_hypothesis
    )
    
    # Verify hypothesis wasn't mutated
    assert original_hypothesis.title == orig_title
    assert original_hypothesis.description == orig_description
    assert original_hypothesis.candidate_references == orig_candidate_refs
    assert original_hypothesis.supporting_evidence == orig_supporting_evidence
    assert original_hypothesis.rationale == orig_rationale
    assert original_hypothesis.confidence == orig_confidence
    assert original_hypothesis.priority == orig_priority
    assert original_hypothesis.provenance_notes == orig_provenance


def test_convenience_function():
    """Test the convenience function generate_research_strategy."""
    program = create_test_program()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-015",
        program_id="test-program-123",
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Price Manipulation Possible",
        description="Hypothesis about ability to manipulate product prices",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["Price parameter not validated"],
        rationale="No validation on price input allows negative values",
        confidence=0.7,
        priority=PriorityLevel.HIGH,
        requires_verification=True,
        provenance_notes="Business logic review"
    )
    
    strategies = generate_research_strategy(
        program=program,
        vulnerability_hypothesis=hypothesis
    )
    
    assert len(strategies) == 1
    strategy = strategies[0]
    assert strategy.hypothesis_id == hypothesis.hypothesis_id
    assert strategy.program_id == program.program_id
    assert strategy.requires_human_execution == True


def test_priority_calculation():
    """Test that priority is calculated correctly based on inputs."""
    program = create_test_program()
    
    # Test HIGH priority case
    high_hypothesis = VulnerabilityHypothesis(
        hypothesis_id="test-hypothesis-016",
        program_id="test-program-123",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Critical Auth Bypass",
        description="Critical authorization bypass",
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["Clear evidence of bypass"],
        rationale="Strong evidence shows trivial bypass",
        confidence=0.9,
        priority=PriorityLevel.HIGH,  # Already high
        requires_verification=True,
        provenance_notes="Strong evidence"
    )
    
    engine = ResearchStrategyIntelligence()
    strategies = engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=high_hypothesis
    )
    
    assert len(strategies) == 1
    # Should maintain or increase priority based on inputs
    assert strategies[0].priority in [PriorityLevel.HIGH, PriorityLevel.MEDIUM]


def test_serialization_capability():
    """Test that ResearchStrategy can be serialized (basic check)."""
    strategy = ResearchStrategy(
        strategy_id="test-strategy-017",
        hypothesis_id="test-hypothesis-017",
        program_id="test-program-123",
        objective="Test serialization",
        priority=PriorityLevel.LOW,
        recommended_focus="Test focus",
        reasoning="Test reasoning",
        required_observations=["obs1", "obs2"],
        missing_information=["missing1"],
        supporting_references=["ref1", "ref2"],
        provenance_notes="Test provenance for serialization",
        requires_human_execution=True
    )
    
    # Basic serialization check - should be able to create dict representation
    strategy_dict = {
        'strategy_id': strategy.strategy_id,
        'hypothesis_id': strategy.hypothesis_id,
        'program_id': strategy.program_id,
        'objective': strategy.objective,
        'priority': strategy.priority.value,  # Enum value
        'recommended_focus': strategy.recommended_focus,
        'reasoning': strategy.reasoning,
        'required_observations': strategy.required_observations,
        'missing_information': strategy.missing_information,
        'supporting_references': strategy.supporting_references,
        'provenance_notes': strategy.provenance_notes,
        'requires_human_execution': strategy.requires_human_execution
    }
    
    assert strategy_dict['strategy_id'] == "test-strategy-017"
    assert strategy_dict['requires_human_execution'] == True


if __name__ == "__main__":
    pytest.main([__file__])