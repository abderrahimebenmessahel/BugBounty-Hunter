from __future__ import annotations
from dataclasses import replace
import pytest
from agent.baseline_live_authorization_compatibility import (BaselineLiveAuthorizationCompatibilityError,audit_baseline_live_authorization_compatibility)
from tests.test_baseline_authorization_materialization import materialized

def test_exact_materialization_audits_as_compatible_but_non_authorizing(tmp_path):
    first=audit_baseline_live_authorization_compatibility(materialized(tmp_path/'a'))
    second=audit_baseline_live_authorization_compatibility(materialized(tmp_path/'b'))
    assert first==second and first.contract_compatible
    assert first.authorization_creation_permitted is False and first.execution_authorized is False
    assert (first.hostname,first.scheme,first.port,first.allowed_path,first.method,first.credential_policy)==('hackerone.com','https',443,'/mcp','GET','none')

@pytest.mark.parametrize('field,value',[
 ('program_id','other'),('asset','https://other.example/mcp'),('asset_type','url'),('target_url','https://hackerone.com/other'),('exact_path','/other'),('method','POST'),('capability','candidate'),('request_budget',2),('credential_policy','TOKEN'),('allow_redirects',True),('allow_query_expansion',True),('allow_payload',True),('execution_authorized',True),('fingerprint',''),
])
def test_binding_capability_and_expansion_mismatch_fails_closed(tmp_path,field,value):
    with pytest.raises(BaselineLiveAuthorizationCompatibilityError):
        audit_baseline_live_authorization_compatibility(replace(materialized(tmp_path),**{field:value}))

def test_module_has_no_live_authorization_or_network_construction():
    source=open(__import__('agent.baseline_live_authorization_compatibility',fromlist=['x']).__file__,encoding='utf-8').read()
    for banned in ('LiveAuthorization(', 'ControlledExecutionGate(', 'import requests', 'import httpx', 'import socket'):
        assert banned not in source
