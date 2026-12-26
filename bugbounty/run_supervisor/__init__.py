"""The run supervisor: the process that actually runs an autonomous run.

The operator GUI must not import the orchestrator.  The GUI package carries
a static proof that it contains no network client and no subprocess call, and
that proof is what keeps the browser surface from ever becoming a second
execution path.  The orchestrator, on the other hand, reaches the campaign
manager and the safety gates.

So the two are joined the way this project has always joined a privileged
component to a read-mostly one: by a file protocol, in a separate process.
The supervisor is that process.  The GUI writes a start request; the
supervisor takes it, selects the candidate, and drives the *same*
``Orchestrator.run_program`` the CLI's ``bbh campaign run`` drives.  There is
one engine, one set of gates, and one run identity; the supervisor only
decides *when* to call it, never *how*.

The supervisor is spawned by ``bbh gui`` (the same way the Hermes bridge
daemon is) and terminates with it.
"""

from __future__ import annotations

from bugbounty.run_supervisor.state import (
    START_REQUEST_SCHEMA_VERSION,
    SUPERVISOR_SCHEMA_VERSION,
    StartRequest,
    read_supervisor_status,
    supervisor_dir,
    write_start_request,
)

__all__ = [
    "START_REQUEST_SCHEMA_VERSION",
    "SUPERVISOR_SCHEMA_VERSION",
    "StartRequest",
    "read_supervisor_status",
    "supervisor_dir",
    "write_start_request",
]
