"""Fresh-process test, invoked only through the unchanged offline guard."""
import json
import os
from pathlib import Path

from agent.offline_snapshots import OperationBinding, SnapshotStore, _canonical
from agent.offline_research_presentation import ActiveContext
from agent.passive_observation_inventory import PassiveSummaryStore


def test_retained_passive_replay():
    root = Path(os.environ['PASSIVE_REPLAY_ROOT'])
    binding = OperationBinding(_canonical(json.loads(os.environ['PASSIVE_REPLAY_BINDING'])))
    active = ActiveContext.resolve(SnapshotStore(root / 'snapshots'), binding)
    summary = PassiveSummaryStore(root / 'summary').load(os.environ['PASSIVE_REPLAY_ID'], active_context=active)
    (root / 'replayed.json').write_text(summary.to_json(), encoding='utf-8')
