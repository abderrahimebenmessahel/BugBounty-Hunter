from __future__ import annotations
import pytest
import agent.baseline_human_authorization_decision as decision_module
from agent.baseline_human_authorization_decision import *
from agent.baseline_human_authorization_request import BaselineHumanAuthorizationRequestState
from agent.research_state_kernel import ResearchStateRepository
from tests.test_baseline_human_authorization_request import ready

def test_durable_requested_rejection_replay_and_grant_fail_closed(tmp_path):
    request=ready(tmp_path/'request');repo=ResearchStateRepository(tmp_path,'13')
    asked=request_human_authorization(repository=repo,request=request,requested_at='2026-09-08T12:00:00+00:00')
    assert asked.decision is BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_REQUESTED and not asked.execution_authorized
    rejected=record_human_authorization_rejection(repository=repo,request=request,prior_record=asked,rejected_at='2026-09-08T12:01:00+00:00',reference='operator-rejection-record')
    assert replay_human_authorization_decisions(repo)==(asked,rejected)
    with pytest.raises(BaselineHumanAuthorizationDecisionError):decision_module._make(request,BaselineHumanAuthorizationDecisionState.HUMAN_AUTHORIZATION_GRANTED,'2026-09-08T12:02:00+00:00','fabricated')
def test_cross_program_and_duplicate_final_fail_closed(tmp_path):
    request=ready(tmp_path/'request');repo=ResearchStateRepository(tmp_path,'13');asked=request_human_authorization(repository=repo,request=request,requested_at='t')
    with pytest.raises(BaselineHumanAuthorizationDecisionError):request_human_authorization(repository=ResearchStateRepository(tmp_path,'other'),request=request,requested_at='t')
    record_human_authorization_rejection(repository=repo,request=request,prior_record=asked,rejected_at='u',reference='operator-rejection-record')
    with pytest.raises(BaselineHumanAuthorizationDecisionError):record_human_authorization_rejection(repository=repo,request=request,prior_record=asked,rejected_at='v',reference='operator-rejection-record')
