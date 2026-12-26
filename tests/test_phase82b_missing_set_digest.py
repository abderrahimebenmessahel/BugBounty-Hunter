"""A persisted set must supply the integrity digest being verified."""

import json
from pathlib import Path

import pytest

from tests.test_phase82b_observed_link_inspection import KEY, run, saved


def test_inspection_refuses_missing_persisted_set_digest(tmp_path):
    store = saved(tmp_path)
    path = Path(store.path_for(KEY))
    data = json.loads(path.read_text())
    del data["set_binding_digest"]
    path.write_text(json.dumps(data))

    with pytest.raises(ValueError, match="set_binding_digest"):
        run(store)
