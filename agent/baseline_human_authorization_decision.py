"""Durable baseline human-authorization decisions; GRANTED is intentionally unavailable."""
from __future__ import annotations
import hashlib,json
from dataclasses import dataclass,replace
from enum import Enum
from agent.baseline_human_authorization_request import BaselineHumanAuthorizationRequest
from agent.research_state_kernel import ResearchEventType,ResearchStateRepository

SCHEMA='bbh-baseline-human-authorization-v1'
class BaselineHumanAuthorizationDecisionError(ValueError): pass
class BaselineHumanAuthorizationDecisionState(str,Enum):
    HUMAN_AUTHORIZATION_REQUESTED='human_authorization_requested'
    HUMAN_AUTHORIZATION_GRANTED='human_authorization_granted'
    HUMAN_AUTHORIZATION_REJECTED='human_authorization_rejected'
def _fp(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:16]
@dataclass(frozen=True)
class BaselineHumanAuthorizationDecisionRecord:
    record_id:str;program_id:str;request_id:str;request_fingerprint:str;decision:BaselineHumanAuthorizationDecisionState
    decision_timestamp:str;human_authorization_reference:str|None;execution_authorized:bool;fingerprint:str
    def material(self):return {'schema':SCHEMA,'record_id':self.record_id,'program_id':self.program_id,'request_id':self.request_id,'request_fingerprint':self.request_fingerprint,'decision':self.decision.value,'decision_timestamp':self.decision_timestamp,'human_authorization_reference':self.human_authorization_reference,'execution_authorized':False}
    def to_dict(self):d=self.material();d['fingerprint']=self.fingerprint;return d
    @classmethod
    def from_dict(cls,d):
        if d.get('schema')!=SCHEMA:raise BaselineHumanAuthorizationDecisionError('unsupported record')
        r=cls(d['record_id'],d['program_id'],d['request_id'],d['request_fingerprint'],BaselineHumanAuthorizationDecisionState(d['decision']),d['decision_timestamp'],d.get('human_authorization_reference'),d['execution_authorized'],d['fingerprint'])
        if r.execution_authorized or r.fingerprint!=_fp(r.material()):raise BaselineHumanAuthorizationDecisionError('forged record')
        return r
def _make(request,state,timestamp,reference=None):
    if state is BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_GRANTED:raise BaselineHumanAuthorizationDecisionError('GRANTED requires an independent verified human-authorization source and is unavailable')
    if not isinstance(timestamp,str) or not timestamp:raise BaselineHumanAuthorizationDecisionError('decision timestamp required')
    if state is BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REQUESTED and reference is not None:raise BaselineHumanAuthorizationDecisionError('request cannot carry human authorization reference')
    rid='baseline-human-decision-'+_fp((request.request_id,state.value,timestamp,reference or ''))
    r=BaselineHumanAuthorizationDecisionRecord(rid,request.program_id,request.request_id,request.fingerprint,state,timestamp,reference,False,'')
    return replace(r,fingerprint=_fp(r.material()))
def request_human_authorization(*,repository,request,requested_at):
    if not isinstance(repository,ResearchStateRepository) or repository.program_id!=request.program_id:raise BaselineHumanAuthorizationDecisionError('repository mismatch')
    r=_make(request,BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REQUESTED,requested_at)
    repository.append_batch(((ResearchEventType.HUMAN_AUTHORIZATION_REQUESTED,r.record_id,(request.request_id,request.fingerprint)),),(r.to_dict(),));return r
def record_human_authorization_rejection(*,repository,request,prior_record,rejected_at,reference):
    if not isinstance(prior_record,BaselineHumanAuthorizationDecisionRecord) or prior_record.decision is not BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REQUESTED:raise BaselineHumanAuthorizationDecisionError('durable requested ancestor required')
    if not isinstance(reference,str) or not reference.strip():raise BaselineHumanAuthorizationDecisionError('explicit rejection reference required')
    history=replay_human_authorization_decisions(repository)
    if prior_record not in history or any(x.request_id==request.request_id and x.decision is not BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REQUESTED for x in history):raise BaselineHumanAuthorizationDecisionError('requested record not durable or already final')
    r=_make(request,BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REJECTED,rejected_at,reference);repository.append_batch(((ResearchEventType.HUMAN_AUTHORIZATION_REJECTED,r.record_id,(prior_record.record_id,request.request_id)),),(r.to_dict(),));return r
def replay_human_authorization_decisions(repository):
    events={x.subject_id:x for x in repository.load_events()};out=[];seen=set()
    for raw in repository.load_records():
        if raw.get('schema')!=SCHEMA:continue
        r=BaselineHumanAuthorizationDecisionRecord.from_dict(raw)
        if r.record_id not in events or r.request_id in seen and r.decision is not BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REQUESTED:raise BaselineHumanAuthorizationDecisionError('invalid or conflicting transition')
        if r.decision is BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REJECTED:seen.add(r.request_id)
        out.append(r)
    return tuple(out)
