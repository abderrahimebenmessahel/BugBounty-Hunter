"""A7 — no private broker is required by the canonical chain.

The project's architectural claim is stated in ``bugbounty/cli/commands/gui.py``:

    "No separate frontend server, no database, no broker."

and in ``docs/engineering/PRODUCTION_ARCHITECTURE_MAP.md``: cross-process
coordination is **durable JSON files claimed once**, not a message bus.

That claim is load-bearing. If a broker, queue, or database were required, the
chain would not be reproducible from the tree alone -- it would need
infrastructure that another operator may not have, which is precisely the
"private broker" this program must rule out.

These tests hold the claim mechanically, in three parts:

1. no canonical chain module imports a broker, queue, or database client;
2. the *state half* of the chain owns no transport at all;
3. the chain has exactly ONE transport seam (``campaign_preparation``, the
   documented shared driver, with an injectable opener), so a second one cannot
   appear without a test failing.

They assert structure, not behaviour. The behavioural proof that the chain runs
end-to-end offline is carried by ``test_supervisor_launch_integration.py`` and
``test_autonomous_launch_gui.py``.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

#: Module prefixes that would make the chain depend on out-of-process
#: infrastructure.  Any of these appearing in a chain module means the claim is
#: false and the architecture map is wrong.
BROKER_OR_DATABASE_CLIENTS = (
    "redis", "pika", "kombu", "amqp", "kafka", "aiokafka", "confluent_kafka",
    "celery", "rq", "zmq", "nats", "pulsar",
    "sqlalchemy", "psycopg", "psycopg2", "pymongo", "motor", "aiosqlite",
    "sqlite3", "MySQLdb", "pymysql", "pyodbc", "duckdb", "clickhouse_driver",
)

#: The modules that make up the canonical chain
#: (``PRODUCTION_ARCHITECTURE_MAP.md`` §3 Call chain A / §4 Call chain B),
#: split by whether they may own transport.
STATE_HALF = (
    "agent/campaign_scheduler.py",
    "agent/autonomous_launch.py",
    "agent/campaign_manager.py",
    "agent/campaign_lifecycle.py",
    "agent/guardian.py",
    "bugbounty/run_supervisor/state.py",
    "bugbounty/run_supervisor/daemon.py",
    "bugbounty/gui/api.py",
    "bugbounty/gui/runtime.py",
)

#: The documented single transport seam.  ``campaign_preparation`` is the
#: shared driver: it builds the request and hands it to an injected opener, so
#: tests and the scheduler can supply a shadowed one.
TRANSPORT_SEAM = "agent/campaign_preparation.py"

#: Everything the claim covers.
CANONICAL_CHAIN = STATE_HALF + (TRANSPORT_SEAM,)

#: Modules that would mean the state half reached the network itself.
TRANSPORT_MODULES = (
    "socket", "ssl", "http.client", "http.server", "urllib.request",
    "urllib.error", "requests", "httpx", "aiohttp", "websocket", "websockets",
    "subprocess", "multiprocessing",
)


def _imports(path: Path) -> set:
    """The module names a file imports (absolute prefixes only)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def _rooted(relative: str) -> Path:
    path = PROJECT_ROOT / relative
    assert path.is_file(), "the chain module is missing: %s" % relative
    return path


def test_no_chain_module_imports_a_broker_queue_or_database_client() -> None:
    offenders = []
    for relative in CANONICAL_CHAIN:
        for name in _imports(_rooted(relative)):
            top = name.split(".")[0]
            if top in BROKER_OR_DATABASE_CLIENTS:
                offenders.append("%s imports %s" % (relative, name))
    assert not offenders, (
        "the canonical chain must not depend on a broker, queue or database; "
        "cross-process coordination is durable JSON files. Offenders: %r"
        % (offenders,))


def test_the_state_half_of_the_chain_owns_no_transport() -> None:
    """The scheduler, manager, guardian, supervisor state and GUI API must not
    open a connection themselves.

    Their entire job is to decide and to record; the one place a request is
    built is the shared driver, which is asserted separately.
    """
    offenders = []
    for relative in STATE_HALF:
        for name in _imports(_rooted(relative)):
            if name in TRANSPORT_MODULES or \
                    any(name.startswith(m + ".") for m in TRANSPORT_MODULES):
                offenders.append("%s imports %s" % (relative, name))
    assert not offenders, (
        "the state half of the chain must own no transport. Offenders: %r"
        % (offenders,))


def test_the_chain_has_exactly_one_transport_seam() -> None:
    """Enumerate the transport importers; require exactly the documented one.

    This is the anti-drift assertion: if a second module starts making
    requests, the broker claim stops being meaningful and this test says so
    instead of letting the architecture map quietly become fiction.
    """
    importers = sorted(
        relative for relative in CANONICAL_CHAIN
        if any(name == "urllib.request"
               or name.startswith("urllib.request.")
               or name in ("requests", "httpx", "aiohttp")
               for name in _imports(_rooted(relative))))
    assert importers == [TRANSPORT_SEAM], (
        "exactly one module may own the transport seam; found %r" % (importers,))


def test_the_transport_seam_accepts_an_injected_opener() -> None:
    """The seam is injectable, which is what lets a test shadow it.

    Without an injectable opener the chain could only be exercised by making a
    real request, and an offline proof of the chain would be impossible.
    """
    source = _rooted(TRANSPORT_SEAM).read_text(encoding="utf-8")
    assert "self._opener" in source, (
        "the transport seam must keep its injectable opener")
    assert "self._opener or urllib.request.urlopen" in source, (
        "the seam must fall back to urllib.request.urlopen only when no opener "
        "was injected")


def test_the_cross_process_protocol_is_files_not_a_service() -> None:
    """The supervisor's protocol module must be pure stdlib and file-based."""
    from bugbounty.run_supervisor import state as supervisor_state

    for forbidden in ("socket", "subprocess", "requests", "urllib.request",
                      "http.client"):
        assert not hasattr(supervisor_state, forbidden), forbidden

    # The protocol's vocabulary is durable *files* claimed once by a move.
    for expected in ("write_launch_request", "list_launch_requests",
                     "take_launch_request", "read_supervisor_status"):
        assert callable(getattr(supervisor_state, expected, None)), expected
