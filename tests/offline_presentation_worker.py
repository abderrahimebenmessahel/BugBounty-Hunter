"""Fresh-process presentation replay with the existing offline guard installed."""
import os
from pathlib import Path
import runpy
import sys


def test_process_presentation():
    import contextlib
    import io
    import json
    from agent.offline_research_presentation import main

    path = Path(os.environ["OFFLINE_PRESENTATION_ARGS"])
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert main(json.loads(path.read_text(encoding="utf-8"))) == 0
    (path.parent / "worker-output.json").write_text(output.getvalue(), encoding="utf-8")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    sys.argv = [str(root / "_phase82b_recovery_offline.py"), "pytest", __file__]
    runpy.run_path(sys.argv[0], run_name="__main__")
