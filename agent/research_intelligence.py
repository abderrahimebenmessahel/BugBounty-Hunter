"""Phase 38 deterministic, read-only research intelligence."""
from dataclasses import dataclass
from typing import Tuple
from agent.universal_highvalue_test_model import UniversalHighValueTest, research_queue_item

@dataclass(frozen=True)
class ResearchOpportunity:
    candidate_binding: str
    capability: str
    priority: int
    supporting_evidence: Tuple[str, ...]
    missing_requirements: Tuple[str, ...]
    conversion_readiness: str
    next_human_action: str | None
    def to_dict(self): return self.__dict__.copy()

def rank_opportunities(tests: Tuple[UniversalHighValueTest, ...]) -> Tuple[ResearchOpportunity, ...]:
    """Stable explainable ordering: ready semantics first, then fewer blockers."""
    items=[]
    for test in tests:
        q=research_queue_item(test); blockers=tuple(test.blocked_reasons)
        items.append(ResearchOpportunity(test.candidate_binding, test.capability.value, len(blockers), test.evidence_references, blockers, test.status.value, q["recommended_human_acquisition_action"]))
    return tuple(sorted(items, key=lambda x:(x.priority, x.capability, x.candidate_binding)))
