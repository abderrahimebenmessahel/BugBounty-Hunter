"""Offline request for a future human authorization decision; never authorization."""
from __future__ import annotations
import hashlib,json
from dataclasses import dataclass
from enum import Enum
from agent.baseline_authorization_eligibility import BaselineAuthorizationEligibility
from agent.baseline_authorization_materialization import BaselineLiveAuthorizationMaterialization, BASELINE_FUTURE_CAPABILITY
from agent.baseline_authorization_policy import BaselineAuthorizationPolicyDecision
from agent.baseline_live_authorization_compatibility import BaselineLiveAuthorizationCompatibility

class BaselineHumanAuthorizationRequestError(ValueError): pass
class BaselineHumanAuthorizationRequestState(str,Enum):
    AUTHORIZATION_REQUEST_DRAFT='authorization_request_draft'
    AUTHORIZATION_REQUEST_READY='authorization_request_ready'
def _fp(v): return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:16]

@dataclass(frozen=True)
class BaselineHumanAuthorizationRequest:
    """Complete request for a human decision, not the decision itself."""
    request_id:str; fingerprint:str; state:BaselineHumanAuthorizationRequestState
    program_id:str; scope_snapshot_fingerprint:str; target_url:str; exact_path:str
    hostname:str; scheme:str; port:int; method:str; capability:str; request_budget:int
    intent_id:str; test_case_id:str; mission_id:str; mission_package_id:str
    approval_packet_id:str; approval_record_id:str; eligibility_id:str
    policy_decision_id:str; materialization_id:str; compatibility_id:str
    not_before_epoch:int; expiration_epoch:int; credential_policy:str='NONE'
    redirect_policy:str='refuse'; human_authorization_required:bool=True
    human_approval_recorded:bool=False; execution_authorized:bool=False

def build_baseline_human_authorization_request(*,materialization:BaselineLiveAuthorizationMaterialization,
        compatibility:BaselineLiveAuthorizationCompatibility,eligibility:BaselineAuthorizationEligibility,
        policy_decision:BaselineAuthorizationPolicyDecision,not_before_epoch:int,expiration_epoch:int,
        current_epoch:int)->BaselineHumanAuthorizationRequest:
    """Make a READY display request; caller cannot provide an approval reference."""
    if not all(isinstance(x,int) and not isinstance(x,bool) for x in (not_before_epoch,expiration_epoch,current_epoch)):
        raise BaselineHumanAuthorizationRequestError('epoch fields must be explicit integers')
    if not_before_epoch>current_epoch or expiration_epoch<=current_epoch or expiration_epoch<=not_before_epoch:
        raise BaselineHumanAuthorizationRequestError('authorization request window is invalid or expired')
    if not isinstance(materialization,BaselineLiveAuthorizationMaterialization) or not isinstance(compatibility,BaselineLiveAuthorizationCompatibility):
        raise BaselineHumanAuthorizationRequestError('typed upstream materialization and compatibility are required')
    expected=(materialization.materialization_id,materialization.program_id,'https://hackerone.com/mcp','/mcp','GET',
        BASELINE_FUTURE_CAPABILITY,1,'NONE',False,compatibility.materialization_id,compatibility.program_id,
        compatibility.hostname,compatibility.scheme,compatibility.port,compatibility.allowed_path,compatibility.method,
        compatibility.capability,compatibility.max_requests,compatibility.redirect_policy,compatibility.credential_policy,
        compatibility.authorization_creation_permitted,compatibility.execution_authorized,eligibility.eligibility_id,
        policy_decision.decision_id,policy_decision.eligibility_id,policy_decision.execution_authorized)
    required=(materialization.materialization_id,'13','https://hackerone.com/mcp','/mcp','GET',BASELINE_FUTURE_CAPABILITY,1,'NONE',False,
        materialization.materialization_id,'13','hackerone.com','https',443,'/mcp','GET',BASELINE_FUTURE_CAPABILITY,1,'refuse','none',False,False,
        materialization.eligibility_id,materialization.policy_decision_id,materialization.eligibility_id,False)
    if expected!=required or materialization.execution_authorized or not compatibility.contract_compatible:
        raise BaselineHumanAuthorizationRequestError('upstream baseline bindings are not exact and non-authorizing')
    material=(materialization.fingerprint,compatibility.fingerprint,not_before_epoch,expiration_epoch)
    fp=_fp(material)
    return BaselineHumanAuthorizationRequest('baseline-human-auth-request-'+fp,fp,BaselineHumanAuthorizationRequestState.AUTHORIZATION_REQUEST_READY,
        materialization.program_id,materialization.scope_snapshot_fingerprint,materialization.target_url,materialization.exact_path,
        'hackerone.com','https',443,'GET',BASELINE_FUTURE_CAPABILITY,1,materialization.intent_id,materialization.test_case_id,
        materialization.mission_id,materialization.mission_package_id,materialization.approval_packet_id,materialization.approval_record_id,
        materialization.eligibility_id,materialization.policy_decision_id,materialization.materialization_id,compatibility.compatibility_id,
        not_before_epoch,expiration_epoch)
