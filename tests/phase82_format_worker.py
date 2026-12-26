"""Explicit subprocess fixture; each child enters the existing offline guard."""

import os
from pathlib import Path
import runpy
import sys


def test_process_boundary():
    import json
    import pytest
    from agent.observed_links import ObservedLinkStore
    from tests.test_phase82b_observed_link_inspection import KEY, record, run, saved

    root = Path(os.environ["P82_FORMAT_ROOT"])
    mode = os.environ["P82_FORMAT_MODE"]
    if mode == "write":
        store = saved(root / "valid")
        broken = saved(root / "broken")
        data = json.loads(Path(broken.path_for(KEY)).read_text())
        del data["observations"][0]["binding_digest"]
        Path(broken.path_for(KEY)).write_text(json.dumps(data))
        (root / "expected.json").write_text(json.dumps({
            "record": store.load(KEY).to_dict(),
            "inspection": run(store).to_dict(),
            "bytes": Path(store.path_for(KEY)).read_bytes().hex(),
        }, sort_keys=True))
    else:
        assert mode == "read"
        expected = json.loads((root / "expected.json").read_text())
        store = ObservedLinkStore(str(root / "valid"))
        assert store.load(KEY).to_dict() == expected["record"] == record().to_dict()
        assert run(store).to_dict() == expected["inspection"]
        assert Path(store.path_for(KEY)).read_bytes().hex() == expected["bytes"]
        with pytest.raises(ValueError, match="binding_digest"):
            run(ObservedLinkStore(str(root / "broken")))


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    sys.argv = [str(root / "_phase82b_recovery_offline.py"), "pytest", __file__]
    runpy.run_path(sys.argv[0], run_name="__main__")
