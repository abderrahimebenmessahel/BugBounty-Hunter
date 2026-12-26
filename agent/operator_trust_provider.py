"""Verification-only Ed25519 provider for externally owned operator attestations."""
from __future__ import annotations
import base64,hashlib,json
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from agent.baseline_human_authorization_request import BaselineHumanAuthorizationRequest

SCHEMA='bbh-operator-trust-v1'; ALGORITHM='ed25519'; PLATFORM='hackerone'; SOURCE='HackerOne'
class OperatorTrustError(ValueError):pass
def _canon(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def _fp(v):return hashlib.sha256(_canon(v)).hexdigest()[:16]
def canonical_authorization_message(request:BaselineHumanAuthorizationRequest)->bytes:
    if not isinstance(request,BaselineHumanAuthorizationRequest):raise OperatorTrustError('typed authorization request required')
    values={'schema':SCHEMA,'program_id':request.program_id,'platform':PLATFORM,'source':SOURCE,'scope_fingerprint':request.scope_snapshot_fingerprint,'asset':request.target_url,'asset_type':'other','url':request.target_url,'path':request.exact_path,'hostname':request.hostname,'scheme':request.scheme,'port':request.port,'method':request.method,'test_case_id':request.test_case_id,'intent_id':request.intent_id,'mission_id':request.mission_id,'mission_package_id':request.mission_package_id,'approval_packet_id':request.approval_packet_id,'approval_record_id':request.approval_record_id,'eligibility_id':request.eligibility_id,'policy_decision_id':request.policy_decision_id,'materialization_id':request.materialization_id,'compatibility_id':request.compatibility_id,'request_id':request.request_id,'request_fingerprint':request.fingerprint,'not_before_epoch':request.not_before_epoch,'expiration_epoch':request.expiration_epoch,'credential_policy':request.credential_policy,'budget':request.request_budget,'redirect_policy':request.redirect_policy,'capability':request.capability}
    if (values['program_id']!='13' or values['url']!='https://hackerone.com/mcp' or values['path']!='/mcp' or values['method']!='GET' or values['capability']!='baseline_observation' or values['budget']!=1 or values['credential_policy']!='NONE' or values['redirect_policy']!='refuse'):raise OperatorTrustError('request bindings are not eligible for attestation')
    return _canon(values)
@dataclass(frozen=True)
class ExternalOperatorTrustAnchor:
    trust_anchor_id:str;operator_reference:str;algorithm:str;public_key_b64:str;key_fingerprint:str;registration_timestamp:str;status:str;fingerprint:str
    @classmethod
    def externally_registered(cls,*,operator_reference,public_key_b64,registration_timestamp):
        if not isinstance(operator_reference,str) or not operator_reference.strip() or not isinstance(registration_timestamp,str) or not registration_timestamp:raise OperatorTrustError('external operator reference and timestamp required')
        try:key=base64.b64decode(public_key_b64,validate=True);Ed25519PublicKey.from_public_bytes(key)
        except Exception as e:raise OperatorTrustError('malformed external Ed25519 public key') from e
        keyfp=hashlib.sha256(key).hexdigest()[:16];data=(operator_reference,ALGORITHM,public_key_b64,registration_timestamp,'ACTIVE');fp=_fp(data)
        return cls('external-operator-anchor-'+fp,operator_reference,ALGORITHM,public_key_b64,keyfp,registration_timestamp,'ACTIVE',fp)
@dataclass(frozen=True)
class SignedHumanAuthorizationAttestation:
    attestation_id:str;trust_anchor_id:str;operator_reference:str;algorithm:str;key_fingerprint:str;request_fingerprint:str;canonical_message_fingerprint:str;signature_b64:str;decision:str;timestamp:str;not_before_epoch:int;expiration_epoch:int;fingerprint:str
def verify_external_attestation(*,anchor:ExternalOperatorTrustAnchor,request:BaselineHumanAuthorizationRequest,attestation:SignedHumanAuthorizationAttestation,current_epoch:int)->bool:
    if not isinstance(anchor,ExternalOperatorTrustAnchor) or anchor.status!='ACTIVE' or anchor.algorithm!=ALGORITHM:raise OperatorTrustError('untrusted anchor')
    message=canonical_authorization_message(request);message_fp=hashlib.sha256(message).hexdigest()[:16]
    if (attestation.decision not in ('GRANTED','REJECTED') or attestation.trust_anchor_id!=anchor.trust_anchor_id or attestation.operator_reference!=anchor.operator_reference or attestation.algorithm!=ALGORITHM or attestation.key_fingerprint!=anchor.key_fingerprint or attestation.request_fingerprint!=request.fingerprint or attestation.canonical_message_fingerprint!=message_fp or not isinstance(current_epoch,int) or current_epoch<attestation.not_before_epoch or current_epoch>=attestation.expiration_epoch):raise OperatorTrustError('attestation binding or window invalid')
    try:signature=base64.b64decode(attestation.signature_b64,validate=True);key=Ed25519PublicKey.from_public_bytes(base64.b64decode(anchor.public_key_b64,validate=True));key.verify(signature,message)
    except (ValueError,InvalidSignature) as e:raise OperatorTrustError('signature verification failed') from e
    return True
