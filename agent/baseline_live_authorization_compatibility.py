"""Non-live audit projection of Phase 55 against the frozen LiveAuthorization contract."""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
from agent.baseline_authorization_materialization import (BASELINE_FUTURE_CAPABILITY, BaselineLiveAuthorizationMaterialization)

class BaselineLiveAuthorizationCompatibilityError(ValueError): pass

def _fp(value: object)->str:
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:16]

@dataclass(frozen=True)
class BaselineLiveAuthorizationCompatibility:
    """Contract analysis only; never a LiveAuthorization or authorization input."""
    compatibility_id: str; fingerprint: str; materialization_id: str; program_id: str
    hostname: str; scheme: str; port: int; allowed_path: str; method: str
    capability: str; max_requests: int; redirect_policy: str; credential_policy: str
    requires_human_authorization_reference: bool = True
    requires_live_expiration_epoch: bool = True
    contract_compatible: bool = True
    authorization_creation_permitted: bool = False
    execution_authorized: bool = False

def audit_baseline_live_authorization_compatibility(materialization: BaselineLiveAuthorizationMaterialization) -> BaselineLiveAuthorizationCompatibility:
    """Validate only exact fields that safely map to the frozen Phase 31 contract."""
    if not isinstance(materialization,BaselineLiveAuthorizationMaterialization):
        raise BaselineLiveAuthorizationCompatibilityError('baseline materialization is required')
    values=(materialization.program_id,materialization.asset,materialization.asset_type,materialization.target_url,
        materialization.exact_path,materialization.method,materialization.capability,materialization.request_budget,
        materialization.credential_policy,materialization.allow_redirects,materialization.allow_query_expansion,
        materialization.allow_payload,materialization.execution_authorized)
    expected=('13','https://hackerone.com/mcp','other','https://hackerone.com/mcp',
        '/mcp','GET',BASELINE_FUTURE_CAPABILITY,1,'NONE',False,False,False,False)
    if values != expected or not materialization.program_id or not materialization.fingerprint:
        raise BaselineLiveAuthorizationCompatibilityError('materialization cannot map exactly to the live contract')
    material=(materialization.materialization_id,materialization.fingerprint,'hackerone.com',443,'/mcp','GET')
    fingerprint=_fp(material)
    return BaselineLiveAuthorizationCompatibility('baseline-live-contract-'+fingerprint,fingerprint,
        materialization.materialization_id,materialization.program_id,'hackerone.com','https',443,'/mcp','GET',
        BASELINE_FUTURE_CAPABILITY,1,'refuse','none')
