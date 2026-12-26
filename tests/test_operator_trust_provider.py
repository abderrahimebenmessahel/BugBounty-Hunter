from __future__ import annotations
import base64,hashlib
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agent.operator_trust_provider import *
from tests.test_baseline_human_authorization_request import ready
def signed(tmp_path):
    request=ready(tmp_path); private=Ed25519PrivateKey.generate();public=private.public_key().public_bytes_raw();anchor=ExternalOperatorTrustAnchor.externally_registered(operator_reference='external-operator-record',public_key_b64=base64.b64encode(public).decode(),registration_timestamp='2026-09-08T00:00:00Z');message=canonical_authorization_message(request);signature=private.sign(message);att=SignedHumanAuthorizationAttestation('att-1',anchor.trust_anchor_id,anchor.operator_reference,'ed25519',anchor.key_fingerprint,request.fingerprint,hashlib.sha256(message).hexdigest()[:16],base64.b64encode(signature).decode(),'GRANTED','2026-09-08T00:00:00Z',100,200,'fixture');return anchor,request,att
def test_external_ed25519_attestation_verifies(tmp_path):
    a,r,x=signed(tmp_path);assert verify_external_attestation(anchor=a,request=r,attestation=x,current_epoch=150)
@pytest.mark.parametrize('field,value',[('signature_b64','bad'),('request_fingerprint','other'),('canonical_message_fingerprint','other'),('decision','AUTO'),('expiration_epoch',150)])
def test_tampered_attestation_fails_closed(tmp_path,field,value):
    from dataclasses import replace
    a,r,x=signed(tmp_path)
    with pytest.raises(OperatorTrustError):verify_external_attestation(anchor=a,request=r,attestation=replace(x,**{field:value}),current_epoch=150)
def test_no_signing_or_private_key_api_in_production_module():
    source=open(__import__('agent.operator_trust_provider',fromlist=['x']).__file__,encoding='utf-8').read()
    for banned in ('Ed25519PrivateKey','private_key','requests','socket','LiveAuthorization('):assert banned not in source
