"""Phase 43 immutable offline lifecycle for tracks and campaign plans."""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Tuple

class Lifecycle(str,Enum): ACTIVE="active"; BLOCKED="blocked"; INVALIDATED="invalidated"; SUPERSEDED="superseded"
@dataclass(frozen=True)
class EvolvingTrack:
    track_id:str; program_id:str; opportunity_ids:Tuple[str,...]; dependencies:Tuple[str,...]; state:Lifecycle; lineage:Tuple[str,...]; fingerprint:str
@dataclass(frozen=True)
class EvolvingPlan:
    plan_id:str; program_id:str; track_ids:Tuple[str,...]; dependencies:Tuple[str,...]; state:Lifecycle; replaces:str|None; fingerprint:str; execution_authorized:bool=False
def _id(prefix,*p): return prefix+sha256("|".join(p).encode()).hexdigest()[:16]
def create_track(program,opportunities,dependencies,lineage=()):
    o,d=tuple(sorted(set(opportunities))),tuple(sorted(set(dependencies)))
    if not program or not o or any(not x for x in o+d+lineage): raise ValueError("invalid track")
    fp=_id("tf-",program,*o,*d,*lineage); return EvolvingTrack("trk-"+fp[3:],program,o,d,Lifecycle.ACTIVE,tuple(sorted(set(lineage))),fp)
def transition_track(track,state,reason):
    if state is Lifecycle.ACTIVE or state is track.state or not reason: raise ValueError("invalid track transition")
    return EvolvingTrack(track.track_id,track.program_id,track.opportunity_ids,track.dependencies,state,track.lineage+(track.track_id,),_id("tf-",track.fingerprint,state.value,reason))
def create_plan(program,tracks,dependencies,replaces=None):
    if not program or not tracks or any(t.program_id!=program for t in tracks): raise ValueError("cross-program plan")
    ids=tuple(sorted(t.track_id for t in tracks)); d=tuple(sorted(set(dependencies))); fp=_id("pf-",program,*ids,*d,*((replaces,) if replaces else ()))
    return EvolvingPlan("plan-"+fp[3:],program,ids,d,Lifecycle.ACTIVE,replaces,fp)
def replan(plan,changed_dependencies):
    changed=set(changed_dependencies)
    if not changed & set(plan.dependencies): return plan,None
    old=EvolvingPlan(plan.plan_id,plan.program_id,plan.track_ids,plan.dependencies,Lifecycle.INVALIDATED,plan.replaces,_id("pf-",plan.fingerprint,"invalidated",*sorted(changed)))
    new=EvolvingPlan("plan-"+_id("pf-",old.fingerprint,"replacement")[3:],plan.program_id,plan.track_ids,plan.dependencies,Lifecycle.ACTIVE,old.plan_id,_id("pf-",old.fingerprint,"replacement"))
    return old,new
