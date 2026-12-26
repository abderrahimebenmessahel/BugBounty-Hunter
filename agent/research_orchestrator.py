"""Phase 43 offline deterministic evidence evolution and orchestration seam."""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Tuple
from agent.research_state_kernel import ResearchStateRepository, ResearchEventType

class EvidenceEvolution(str,Enum):
    NEW="new"; UNCHANGED="unchanged"; STRENGTHENING="strengthening"; WEAKENING="weakening"; CONTRADICTING="contradicting"; INVALIDATING="invalidating"; DUPLICATE="duplicate"; UNKNOWN="unknown"
class Readiness(str,Enum): READY="ready"; NOT_READY="not_ready"; INVALIDATED="invalidated"; BLOCKED="blocked"
class HypothesisClass(str,Enum): STRONGLY_SUPPORTED="strongly_supported"; SUPPORTED="supported"; UNDERDETERMINED="underdetermined"; CONTRADICTED="contradicted"; INVALIDATED="invalidated"
@dataclass(frozen=True)
class DependencyNode: node_id:str; program_id:str; kind:str; provenance:str|None=None
@dataclass(frozen=True)
class DependencyEdge: edge_id:str; program_id:str; source_id:str; destination_id:str; relation:str
@dataclass(frozen=True)
class ResearchDependencyGraph:
    program_id:str; nodes:Tuple[DependencyNode,...]; edges:Tuple[DependencyEdge,...]
@dataclass(frozen=True)
class HypothesisCompetition:
    program_id:str; hypothesis_id:str; supporting:Tuple[str,...]; contradicting:Tuple[str,...]; unknown:Tuple[str,...]; classification:HypothesisClass; discriminating_requirements:Tuple[str,...]; fingerprint:str
@dataclass(frozen=True)
class RankedAction:
    action_id:str; program_id:str; requirements:Tuple[str,...]; opportunities:Tuple[str,...]; hypotheses:Tuple[str,...]; score:int; explanation:Tuple[str,...]; execution_authorized:bool=False
@dataclass(frozen=True)
class EvidenceImpact:
    program_id:str; evidence_id:str; evolution:EvidenceEvolution; affected_subject_ids:Tuple[str,...]; reason:str; fingerprint:str
@dataclass(frozen=True)
class OrchestrationResult:
    program_id:str; impacts:Tuple[EvidenceImpact,...]; next_subject_id:str|None; readiness:Readiness; reasons:Tuple[str,...]; execution_authorized:bool=False
def _fp(*p): return sha256("|".join(p).encode()).hexdigest()[:16]
def evolve(program_id:str, prior_evidence:Tuple[str,...], current_evidence:Tuple[str,...], dependencies:Tuple[Tuple[str,Tuple[str,...]],...])->OrchestrationResult:
    if not program_id or any(not x for x in prior_evidence+current_evidence): raise ValueError("invalid evidence identity")
    p=set(prior_evidence); c=set(current_evidence); impacts=[]
    for evidence in sorted(p|c):
        state=EvidenceEvolution.NEW if evidence not in p else EvidenceEvolution.INVALIDATING if evidence not in c else EvidenceEvolution.UNCHANGED
        subjects=tuple(sorted(s for s,refs in dependencies if evidence in refs))
        impacts.append(EvidenceImpact(program_id,evidence,state,subjects,"structural evidence comparison","imp-"+_fp(program_id,evidence,state.value,*subjects)))
    invalid=tuple(x for x in impacts if x.evolution is EvidenceEvolution.INVALIDATING and x.affected_subject_ids)
    active=tuple(sorted({s for x in impacts if x.evolution is not EvidenceEvolution.INVALIDATING for s in x.affected_subject_ids}))
    return OrchestrationResult(program_id,tuple(impacts),active[0] if active else None,Readiness.INVALIDATED if invalid else (Readiness.READY if active else Readiness.BLOCKED),("invalidated="+str(len(invalid)),"active="+str(len(active))))

def dependency_graph(program_id:str,nodes:Tuple[DependencyNode,...],edges:Tuple[DependencyEdge,...])->ResearchDependencyGraph:
    ids={n.node_id for n in nodes}
    if not program_id or any(n.program_id!=program_id or not n.node_id or n.kind not in {"evidence","hypothesis","opportunity","requirement","track","plan","action"} for n in nodes): raise ValueError("invalid graph node")
    if any(e.program_id!=program_id or e.source_id not in ids or e.destination_id not in ids or e.source_id==e.destination_id or not e.relation for e in edges): raise ValueError("invalid graph edge")
    # Directed dependency cycles are prohibited for this graph.
    adjacency={x:set() for x in ids}
    for e in edges: adjacency[e.source_id].add(e.destination_id)
    def visit(x,seen,stack):
        if x in stack: raise ValueError("cyclic dependency")
        if x not in seen:
            seen.add(x); stack.add(x)
            for y in adjacency[x]: visit(y,seen,stack)
            stack.remove(x)
    seen=set()
    for x in sorted(ids): visit(x,seen,set())
    return ResearchDependencyGraph(program_id,tuple(sorted(nodes,key=lambda n:n.node_id)),tuple(sorted(edges,key=lambda e:e.edge_id)))

def compete(program_id:str,hypothesis_id:str,supporting:Tuple[str,...],contradicting:Tuple[str,...],unknown:Tuple[str,...],requirements:Tuple[str,...]=())->HypothesisCompetition:
    if not program_id or not hypothesis_id or set(supporting)&set(contradicting): raise ValueError("invalid competing hypothesis evidence")
    cls=HypothesisClass.INVALIDATED if "invalidated" in contradicting else HypothesisClass.CONTRADICTED if contradicting else HypothesisClass.STRONGLY_SUPPORTED if len(set(supporting))>=3 else HypothesisClass.SUPPORTED if supporting else HypothesisClass.UNDERDETERMINED
    s,c,u,r=(tuple(sorted(set(x))) for x in (supporting,contradicting,unknown,requirements)); return HypothesisCompetition(program_id,hypothesis_id,s,c,u,cls,r,"cmp-"+_fp(program_id,hypothesis_id,cls.value,*s,*c,*u,*r))

def rank_actions(program_id:str,requirements:Tuple[Tuple[str,Tuple[str,...],Tuple[str,...]],...])->Tuple[RankedAction,...]:
    grouped={}
    for req,opps,hyps in requirements:
        if not req or any(not x for x in opps+hyps): raise ValueError("malformed action dependency")
        entry=grouped.setdefault(req,[set(),set()]); entry[0].update(opps); entry[1].update(hyps)
    result=[]
    for req,(opps,hyps) in grouped.items():
        o,h=tuple(sorted(opps)),tuple(sorted(hyps)); score=min(100,len(o)*20+len(h)*15)
        result.append(RankedAction("act-"+_fp(program_id,req,*o,*h),program_id,(req,),o,h,score,("unlocks="+str(len(o)),"discriminates="+str(len(h)),"cost=1")))
    return tuple(sorted(result,key=lambda x:(-x.score,x.action_id)))

class ResearchOrchestrator:
    def __init__(self, repository:ResearchStateRepository): self.repository=repository
    def reconcile(self,prior,current,dependencies):
        result=evolve(self.repository.program_id,prior,current,dependencies)
        for impact in result.impacts:
            if impact.evolution is EvidenceEvolution.INVALIDATING: self.repository.append(ResearchEventType.EVIDENCE_INVALIDATED,impact.evidence_id,impact.affected_subject_ids)
        return result, self.repository.load_snapshot()
