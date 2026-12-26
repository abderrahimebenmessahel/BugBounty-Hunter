"""Fresh-process retained replay worker, invoked only via guarded pytest."""
import json
import os
from pathlib import Path

from agent.offline_snapshots import OperationBinding, SnapshotStore, _canonical
from agent.passive_observation_inventory import PassiveSummaryStore
from agent.passive_evidence_requirements import PassiveResearchPlanStore


def test_retained_requirements_restart():
    root = Path(os.environ['EGR_ROOT'])
    binding = OperationBinding(_canonical(json.loads(os.environ['EGR_BINDING'])))
    plan = PassiveResearchPlanStore(root / 'plans').load(os.environ['EGR_PLAN_ID'],
        snapshot_store=SnapshotStore(root / 'snapshots'), designation=binding,
        summary_store=PassiveSummaryStore(root / 'summaries'), summary_id=os.environ['EGR_SUMMARY_ID'])
    assert plan.present().endswith('STOP\n')
    (root / 'requirements-replayed.json').write_bytes(plan.payload_json)
