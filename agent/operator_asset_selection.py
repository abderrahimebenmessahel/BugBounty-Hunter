"""Offline explicit selection of an already persisted Program/Scope asset."""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
from typing import Tuple
from urllib.parse import urlsplit

from agent.research_state_kernel import ResearchEventType, ResearchStateRepository, ResearchStateSnapshot
from models.program import Program

SELECTION_SCHEMA="bbh-operator-asset-selection-v1"
def _digest(value): return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()[:16]

@dataclass(frozen=True)
class PersistedProgramSummary:
    program_id:str; workflow_id:str; handle:str; name:str; platform:str; in_scope_count:int

@dataclass(frozen=True)
class OperatorAssetSelection:
    selection_id:str; program_id:str; workflow_id:str; asset_value:str; asset_type:str; exact_path:str|None; selected_by:str; fingerprint:str; snapshot:ResearchStateSnapshot; execution_authorized:bool=False

def list_persisted_programs(workflows:Tuple[object,...])->Tuple[PersistedProgramSummary,...]:
    result=[]; seen=set()
    for workflow in workflows:
        program=getattr(workflow,"program",None); workflow_id=getattr(workflow,"workflow_id",None)
        if not isinstance(program,Program) or not workflow_id or program.program_id in seen or program.scope is None or program.scope.program_id!=program.program_id: raise ValueError("invalid or ambiguous persisted workflow")
        seen.add(program.program_id); handle=(program.scope.notes or "").removeprefix("HackerOne program handle: ")
        result.append(PersistedProgramSummary(program.program_id,workflow_id,handle,program.name,program.platform,len(program.scope.in_scope)))
    return tuple(sorted(result,key=lambda item:(item.program_id,item.workflow_id)))

def present_scope(program:Program, workflow_id:str)->Tuple[dict,...]:
    if not isinstance(program,Program) or not workflow_id or program.scope is None or program.scope.program_id!=program.program_id: raise ValueError("program/workflow scope mismatch")
    return tuple({"asset_value":asset.value,"asset_type":asset.asset_type.value if hasattr(asset.asset_type,"value") else str(asset.asset_type),"description":asset.description,"path":_recorded_path(asset.value)} for asset in sorted(program.scope.in_scope,key=lambda a:(a.value,str(a.asset_type))))

def _recorded_path(value:str)->str|None:
    parts=urlsplit(value)
    return parts.path if parts.scheme=="https" and parts.netloc and parts.path not in ("", "/") else None

def select_asset(repository:ResearchStateRepository, program:Program, workflow_id:str, asset_value:str, selected_by:str, exact_path:str|None=None)->OperatorAssetSelection:
    if not isinstance(program,Program) or repository.program_id!=program.program_id or not workflow_id or not selected_by or program.scope is None or program.scope.program_id!=program.program_id: raise ValueError("selection identity mismatch")
    matches=[asset for asset in program.scope.in_scope if asset.value==asset_value]
    if len(matches)!=1: raise ValueError("asset is absent, out of scope, or ambiguous")
    asset=matches[0]; recorded_path=_recorded_path(asset.value)
    if exact_path is not None and exact_path!=recorded_path: raise ValueError("path is not recorded for selected scope asset")
    material=(SELECTION_SCHEMA,program.program_id,workflow_id,asset.value,str(asset.asset_type),recorded_path or "",selected_by)
    fingerprint=_digest(material); selection_id="asset-selection-"+fingerprint
    record={"record_id":selection_id,"program_id":program.program_id,"workflow_id":workflow_id,"asset_value":asset.value,"asset_type":asset.asset_type.value if hasattr(asset.asset_type,"value") else str(asset.asset_type),"exact_path":recorded_path,"selected_by":selected_by,"fingerprint":""}
    record["fingerprint"]=_digest({key:value for key,value in record.items() if key!="fingerprint"})
    snapshot=repository.append_batch(((ResearchEventType.OPERATOR_ASSET_SELECTED,selection_id,(workflow_id,asset.value,recorded_path or "not_specified")),),(record,))
    return OperatorAssetSelection(selection_id,program.program_id,workflow_id,asset.value,record["asset_type"],recorded_path,selected_by,fingerprint,snapshot)

def selection_readiness(workflow:object, selection:OperatorAssetSelection)->dict:
    if getattr(workflow,"workflow_id",None)!=selection.workflow_id or getattr(workflow,"program_id",None)!=selection.program_id: raise ValueError("selection/workflow mismatch")
    return {"program_id":selection.program_id,"asset":selection.asset_value,"path":selection.exact_path or "NOT_SPECIFIED","scope":"PASS","existing_evidence":"YES" if getattr(workflow,"bootstrap_evidence_references",()) else "NO","candidate":"YES" if getattr(workflow,"hypotheses",()) else "NO","security_test_case":"READY" if getattr(workflow,"security_test_cases",()) else "NOT_READY","phase46":"BLOCKED","live_authorization":"NOT_CREATED","phase31":"NOT_EXECUTED","next_required_legitimate_artifact":"target-specific externally recorded evidence with valid provenance, bound to this selected program and asset"}
