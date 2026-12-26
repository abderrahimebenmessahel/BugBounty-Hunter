"""Phase 42 durable, offline event state for research planning only."""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping, Tuple

SCHEMA = "bbh-research-state-v1"

class ResearchEventType(str, Enum):
    DECISION_CREATED="decision_created"; REQUIREMENT_IDENTIFIED="requirement_identified"
    REQUIREMENT_SATISFIED="requirement_satisfied"; PLAN_CREATED="plan_created"
    PLAN_SUPERSEDED="plan_superseded"; EVIDENCE_INVALIDATED="evidence_invalidated"
    CHECKPOINTED="checkpointed"
    ACQUISITION_RESULT_SUBMITTED="acquisition_result_submitted"
    ACQUISITION_RESULT_ADMITTED="acquisition_result_admitted"
    ACQUISITION_RESULT_REJECTED="acquisition_result_rejected"
    SEMANTIC_ARTIFACT_PROMOTED="semantic_artifact_promoted"
    EXTERNAL_EVIDENCE_ADMITTED="external_evidence_admitted"
    EXTERNAL_EVIDENCE_REJECTED="external_evidence_rejected"
    OPERATOR_ASSET_SELECTED="operator_asset_selected"
    APPROVAL_REQUESTED="approval_requested"
    APPROVAL_GRANTED="approval_granted"
    APPROVAL_REJECTED="approval_rejected"
    HUMAN_AUTHORIZATION_REQUESTED="human_authorization_requested"
    HUMAN_AUTHORIZATION_REJECTED="human_authorization_rejected"

def _fp(*parts: str) -> str: return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

@dataclass(frozen=True)
class ResearchEvent:
    event_id:str; program_id:str; revision:int; event_type:ResearchEventType; subject_id:str; references:Tuple[str,...]; fingerprint:str
    @classmethod
    def create(cls, program_id:str, revision:int, event_type:ResearchEventType, subject_id:str, references:Tuple[str,...]=()):
        if not program_id or revision < 1 or not subject_id or any(not x for x in references): raise ValueError("invalid research event")
        refs=tuple(sorted(set(references))); fp=_fp(SCHEMA,program_id,str(revision),event_type.value,subject_id,*refs)
        return cls("evt-"+fp,program_id,revision,event_type,subject_id,refs,fp)
    def to_dict(self): return {"event_id":self.event_id,"program_id":self.program_id,"revision":self.revision,"event_type":self.event_type.value,"subject_id":self.subject_id,"references":list(self.references),"fingerprint":self.fingerprint}
    @classmethod
    def from_dict(cls,d):
        e=cls(d["event_id"],d["program_id"],d["revision"],ResearchEventType(d["event_type"]),d["subject_id"],tuple(d["references"]),d["fingerprint"])
        expected=cls.create(e.program_id,e.revision,e.event_type,e.subject_id,e.references)
        if e!=expected: raise ValueError("forged or corrupted event")
        return e

@dataclass(frozen=True)
class ResearchStateSnapshot:
    program_id:str; revision:int; event_fingerprints:Tuple[str,...]; active_subjects:Tuple[str,...]; fingerprint:str
    def to_dict(self): return {"schema":SCHEMA,"program_id":self.program_id,"revision":self.revision,"event_fingerprints":list(self.event_fingerprints),"active_subjects":list(self.active_subjects),"fingerprint":self.fingerprint}
    @classmethod
    def from_dict(cls,d):
        if d.get("schema")!=SCHEMA: raise ValueError("unsupported snapshot schema")
        s=cls(d["program_id"],d["revision"],tuple(d["event_fingerprints"]),tuple(d["active_subjects"]),d["fingerprint"])
        if s.fingerprint!=_fp(SCHEMA,s.program_id,str(s.revision),*s.event_fingerprints,*s.active_subjects): raise ValueError("corrupted snapshot")
        return s

def replay(program_id:str, events:Tuple[ResearchEvent,...])->ResearchStateSnapshot:
    ordered=tuple(sorted(events,key=lambda e:e.revision))
    if any(e.program_id!=program_id for e in ordered) or any(e.revision!=i+1 for i,e in enumerate(ordered)): raise ValueError("cross-program or non-contiguous event log")
    subjects=set()
    for event in ordered:
        if event.event_type in (ResearchEventType.PLAN_SUPERSEDED,ResearchEventType.EVIDENCE_INVALIDATED): subjects.discard(event.subject_id)
        else: subjects.add(event.subject_id)
    fps=tuple(e.fingerprint for e in ordered); active=tuple(sorted(subjects)); revision=len(ordered)
    return ResearchStateSnapshot(program_id,revision,fps,active,_fp(SCHEMA,program_id,str(revision),*fps,*active))

class ResearchStateRepository:
    """Single-program JSON store. It fails closed on malformed or mixed state."""
    def __init__(self, directory:Path, program_id:str): self.directory=Path(directory); self.program_id=program_id
    @property
    def path(self): return self.directory/("research-state-"+self.program_id+".json")
    def load_events(self)->Tuple[ResearchEvent,...]:
        if not self.path.exists(): return ()
        try: data=json.loads(self.path.read_text(encoding="utf-8"))
        except Exception as exc: raise ValueError("corrupted research state") from exc
        if data.get("schema")!=SCHEMA or data.get("program_id")!=self.program_id: raise ValueError("state identity mismatch")
        return tuple(ResearchEvent.from_dict(x) for x in data.get("events",[]))
    def load_records(self)->Tuple[dict,...]:
        """Read generic, fingerprinted offline records kept with the event log.

        Records are deliberately opaque to the state kernel: their owning
        admission boundary validates their meaning.  The kernel only enforces
        program isolation, canonical JSON integrity, and exact event linkage.
        """
        if not self.path.exists(): return ()
        try: data=json.loads(self.path.read_text(encoding="utf-8"))
        except Exception as exc: raise ValueError("corrupted research state") from exc
        records=data.get("records", [])
        if not isinstance(records,list): raise ValueError("corrupted research records")
        seen=set(); validated=[]
        for record in records:
            if not isinstance(record,dict) or record.get("program_id")!=self.program_id:
                raise ValueError("record identity mismatch")
            record_id=record.get("record_id"); fingerprint=record.get("fingerprint")
            if not isinstance(record_id,str) or not record_id or record_id in seen or not isinstance(fingerprint,str):
                raise ValueError("invalid research record")
            material=dict(record); material.pop("fingerprint",None)
            canonical=json.dumps(material,sort_keys=True,separators=(",",":"))
            if fingerprint!=hashlib.sha256(canonical.encode()).hexdigest()[:16]: raise ValueError("forged or corrupted research record")
            seen.add(record_id); validated.append(record)
        return tuple(validated)
    def append_batch(self, entries:Tuple[Tuple[ResearchEventType,str,Tuple[str,...]],...], records:Tuple[Mapping,...]=())->ResearchStateSnapshot:
        """Atomically persist a finite offline transition and its immutable records."""
        events=self.load_events(); existing=self.load_records(); known={x["record_id"] for x in existing}
        normalized=[]
        for record in records:
            item=dict(record); record_id=item.get("record_id")
            if not isinstance(record_id,str) or not record_id or record_id in known: raise ValueError("duplicate or invalid research record")
            if item.get("program_id")!=self.program_id: raise ValueError("record identity mismatch")
            supplied=item.get("fingerprint"); material=dict(item); material.pop("fingerprint",None)
            expected=hashlib.sha256(json.dumps(material,sort_keys=True,separators=(",",":")).encode()).hexdigest()[:16]
            if supplied!=expected: raise ValueError("forged research record")
            known.add(record_id); normalized.append(item)
        additions=tuple(ResearchEvent.create(self.program_id,len(events)+i+1,kind,subject,refs) for i,(kind,subject,refs) in enumerate(entries))
        snapshot=replay(self.program_id,events+additions)
        self.directory.mkdir(parents=True,exist_ok=True)
        payload={"schema":SCHEMA,"program_id":self.program_id,"events":[e.to_dict() for e in events+additions],"records":list(existing)+normalized,"snapshot":snapshot.to_dict()}
        self.path.write_text(json.dumps(payload,sort_keys=True),encoding="utf-8")
        return snapshot
    def append(self,event_type:ResearchEventType,subject_id:str,references:Tuple[str,...]=())->ResearchStateSnapshot:
        return self.append_batch(((event_type,subject_id,references),))
    def load_snapshot(self)->ResearchStateSnapshot:
        events=self.load_events(); expected=replay(self.program_id,events)
        data=json.loads(self.path.read_text(encoding="utf-8")); stored=ResearchStateSnapshot.from_dict(data["snapshot"])
        if stored!=expected: raise ValueError("snapshot/event-log mismatch")
        return stored
