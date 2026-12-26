"""Independent read/research process using the existing strict offline guard."""

import os
from pathlib import Path
import runpy
import sys


def test_process_research():
    import json
    from agent.observed_links import ObservedLinkStore
    from tests.test_observed_link_research import run

    root = Path(os.environ["OBSERVED_RESEARCH_ROOT"])
    result = run(ObservedLinkStore(str(root)))
    (root / "research-output.json").write_text(
        json.dumps(result.to_dict(), sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    sys.argv = [str(root / "_phase82b_recovery_offline.py"), "pytest", __file__]
    runpy.run_path(sys.argv[0], run_name="__main__")
