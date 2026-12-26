"""The loopback fixture program record.

A real, offline program record for the loopback fixture the discovery suite
serves on ``127.0.0.1:443``.  Preparation refuses to assemble an operation
without a persisted program record, so the fixture campaign needs one on disk;
this is that record, in the shape ``state.program_repository`` actually reads.

It is deliberately minimal and deliberately honest:

* the program id is a fixture id that collides with no real HackerOne program;
* the scope names the loopback asset and nothing else, so nothing outside the
  fixture is reachable;
* ``semantics_version`` is 2 and the scope is literal, so the wildcard-semantics
  path is exercised rather than bypassed;
* no credential, no approval and no bounty amount is recorded -- the campaign
  asks for what it needs and the operator (or the test) supplies it.  The
  record carries only the fields ``Program`` actually accepts; a request limit
  the model cannot carry would break its constructor, so the budget comes from
  the operator policy the caller passes instead.

The record is written into the caller's own programs directory, never into the
repository's live ``data/programs``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

#: The fixture program's id.  A real HackerOne id is never used.
PROGRAM_ID = "99990001"

#: The loopback asset the fixture serves, and the only thing in scope.
ASSET = "127.0.0.1"

LOCAL_HOST = "127.0.0.1"
#: Port 443 is one of the frozen authorization model's authorized ports, which
#: is why the fixture serves there rather than on an arbitrary ephemeral port.
LOCAL_PORT = 443
VULNERABLE_PATH = "/vault/account"


def fixture_program_record() -> Dict[str, Any]:
    """The persisted program record for the loopback fixture."""
    return {
        "program_id": PROGRAM_ID,
        "name": "Loopback Fixture Program",
        "platform": "hackerone",
        "status": "active",
        "reward": {"currency": "USD", "has_bounty": True},
        "url": "https://hackerone.com/loopback-fixture",
        "last_reviewed": "2026-11-13T00:00:00+00:00",
        "notes": "an offline test fixture; not a real program",
        "scope": {
            "program_id": PROGRAM_ID,
            "semantics_version": 2,
            "source": "fixture",
            "in_scope": [
                {"value": ASSET, "asset_type": "url",
                 "description": "the loopback fixture the suite serves",
                 "authoritative_value": ASSET},
            ],
            "out_of_scope": [],
            "testing_limitations": ["GET and HEAD only",
                                    "the loopback fixture only"],
            "restrictions": ["rate_limited"],
            "notes": "an offline test fixture; not a real program",
        },
        "restrictions": ["rate_limited"],
    }


def write_fixture_program(programs_dir: Path) -> Path:
    """Persist the fixture program record and return its path."""
    directory = Path(programs_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ("%s.json" % PROGRAM_ID)
    payload = json.dumps(fixture_program_record(), sort_keys=True,
                         indent=2).encode("utf-8")
    path.write_bytes(payload)
    return path