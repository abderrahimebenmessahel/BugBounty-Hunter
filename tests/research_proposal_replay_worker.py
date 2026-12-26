"""Fresh-process proposal replay worker; invoked only through guarded pytest."""
import json
import os
from pathlib import Path
from agent.offline_snapshots import OperationBinding, SnapshotStore, _canonical
from agent.passive_observation_inventory import PassiveSummaryStore
from agent.passive_evidence_requirements import PassiveResearchPlanStore
from agent.passive_evidence_satisfaction import EvidenceSatisfactionStore
from agent.observed_links import ObservedLinkStore
from agent.research_task_orchestration import ResearchProposalStore


def test_research_proposal_restart():
    root = Path(os.environ['RPROP_ROOT'])
    dependencies = dict(snapshot_store=SnapshotStore(os.environ['RPROP_SNAPSHOTS']),
        designation=OperationBinding(_canonical(json.loads(os.environ['RPROP_BINDING']))),
        summary_store=PassiveSummaryStore(root / 'summaries'),
        source_summary_id=os.environ['RPROP_SOURCE'],
        plan_store=PassiveResearchPlanStore(root / 'plans'),
        original_plan_id=os.environ['RPROP_PLAN'],
        evidence_summary_ids=(os.environ['RPROP_EVIDENCE'],),
        observed_link_store=ObservedLinkStore(root / 'evidence'))
    dependencies.update(satisfaction_store=EvidenceSatisfactionStore(root / 'states'),
                        satisfaction_state_id=os.environ['RPROP_STATE'])
    store = ResearchProposalStore(root / 'proposals')
    plan = store.load_plan(os.environ['RPROP_PROPOSAL'], **dependencies)
    assert plan.present().endswith('STOP\n')
    request = store.load_review(os.environ['RPROP_REQUEST'],
        request_id=os.environ['RPROP_REQUEST'], terminal=False,
        plan_id=plan.plan_id, **dependencies)
    decision = store.load_review(os.environ['RPROP_DECISION'],
        request_id=os.environ['RPROP_REQUEST'], terminal=True,
        plan_id=plan.plan_id, **dependencies)
    assert decision.to_dict()['request_id'] == request.review_id
    assert decision.to_dict()['status'] in ('approved', 'rejected')
    assert decision.to_dict()['execution_ready'] is False
    (root / 'research-proposal-replayed.json').write_bytes(decision.payload_json)
