import socket
import sys
from pathlib import Path
import tempfile
import os

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture
def tmp_project(tmp_path: Path) -> Path:
    """Provide a temporary directory with the same sub-structure as data/."""
    for sub in ("programs", "scope", "findings", "checkpoints", "logs", "reports"):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    return tmp_path


# The VulnerabilityProfileRegistry is process-global.  Seven production
# profiles register themselves when ``agent`` is imported; several legacy tests
# clear the registry and restore only two of them, which left later modules in
# the same session seeing a partial registry.  Snapshot and restore around every
# test so each one starts and ends with the production set.  No test's own
# clear/register calls are affected -- this only governs the state left behind.
@pytest.fixture(autouse=True)
def restore_profile_registry():
    import agent  # noqa: F401 -- ensures the seven production profiles register
    from agent.vulnerability_profile import VulnerabilityProfileRegistry
    snapshot = dict(VulnerabilityProfileRegistry._profiles)
    yield
    VulnerabilityProfileRegistry._profiles.clear()
    VulnerabilityProfileRegistry._profiles.update(snapshot)


# ---------------------------------------------------------------------------
# Offline network guard
# ---------------------------------------------------------------------------
#
# The suite is offline by design, but until now that was a convention proven
# file by file: three modules installed their own socket guard and two others
# only asserted the property after the fact, so a new test module that reached
# the network would have done so silently.  This guard makes the whole suite
# loopback-only, which is exactly what the project's own fixtures need: the
# Phase 31 local-end-to-end tests speak HTTPS to 127.0.0.1, the GUI listens on
# loopback, and nothing else may leave the machine.
#
# A blocked attempt is recorded *and* raised, so an unintended external access
# fails loudly at its own site rather than being discovered later.  The raised
# type is a ``ConnectionError`` subclass, so production code that already
# fails closed on connection errors keeps behaving the same way under test.
#
# A module that installs its own stricter guard (one that blocks loopback too)
# still wins: its fixture replaces ``socket.socket`` after this one patches the
# methods, and its own assertions about zero network access stand.

#: Every blocked attempt this session made: ``("connect", address)`` and
#: ``("resolve", host)`` pairs.  A test can assert it is empty; a reviewer can
#: read what was blocked and where.
NETWORK_ATTEMPTS: list = []

#: Hostnames that name this machine and are therefore never an external
#: destination.
_LOOPBACK_NAMES = frozenset({
    "localhost", "", "::1", "0:0:0:0:0:0:0:1", "ip6-localhost",
    "ip6-loopback",
})


class ExternalNetworkBlocked(ConnectionError):
    """An offline test attempted a connection that was not loopback."""


def _is_loopback(host) -> bool:
    text = str(host or "")
    if text in _LOOPBACK_NAMES:
        return True
    if text.startswith("127.") or text.startswith("::ffff:127."):
        return True
    return False


def _host_of(address) -> str:
    if isinstance(address, (tuple, list)) and address:
        return str(address[0])
    return str(address)


@pytest.fixture(autouse=True)
def loopback_only_network():
    """Refuse every non-loopback connection for the duration of a test."""
    sock_connect = getattr(socket.socket, "connect", None)
    sock_connect_ex = getattr(socket.socket, "connect_ex", None)
    if not callable(sock_connect) or not callable(sock_connect_ex):
        # A stricter guard has already replaced ``socket.socket`` with a stub
        # that refuses every connection, loopback included.  Its own
        # assertions about zero network access stand, and patching methods
        # on a stub is impossible -- so this guard yields to it.
        yield
        return
    real_connect = sock_connect
    real_connect_ex = sock_connect_ex
    real_create_connection = socket.create_connection
    real_getaddrinfo = socket.getaddrinfo

    def _refuse(kind: str, address):
        NETWORK_ATTEMPTS.append((kind, address))
        raise ExternalNetworkBlocked(
            "offline test attempted %s to %r; this suite is loopback-only"
            % (kind, address))

    def guarded_connect(sock, address, *args, **kwargs):
        if not _is_loopback(_host_of(address)):
            _refuse("connect", address)
        return real_connect(sock, address, *args, **kwargs)

    def guarded_connect_ex(sock, address, *args, **kwargs):
        if not _is_loopback(_host_of(address)):
            _refuse("connect_ex", address)
        return real_connect_ex(sock, address, *args, **kwargs)

    def guarded_create_connection(address, *args, **kwargs):
        if not _is_loopback(_host_of(address)):
            _refuse("create_connection", address)
        return real_create_connection(address, *args, **kwargs)

    def guarded_getaddrinfo(host, port, *args, **kwargs):
        if host and not _is_loopback(host):
            _refuse("resolve", host)
        return real_getaddrinfo(host, port, *args, **kwargs)

    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex
    socket.create_connection = guarded_create_connection
    socket.getaddrinfo = guarded_getaddrinfo
    try:
        yield
    finally:
        socket.socket.connect = real_connect
        socket.socket.connect_ex = real_connect_ex
        socket.create_connection = real_create_connection
        socket.getaddrinfo = real_getaddrinfo


# ---------------------------------------------------------------------------
# Operator-evidence fixture contract
# ---------------------------------------------------------------------------
# Some tests exercise a pinned historical artifact (a reconstruction source, a
# retained Phase 64 execution record, a closed campaign's operations).  The W6
# review showed that those artifacts were never committed; the remediation
# quarantines them rather than fabricating or redistributing them.  The
# contract below records the exact missing paths and the reason each one cannot
# be synthesized.  When the path is present, the test runs normally.

def pytest_collection_modifyitems(config, items):
    import json

    contract_path = PROJECT_ROOT / "tests" / "fixtures" / \
        "operator_evidence_contract.json"
    if not contract_path.is_file():
        return
    try:
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    reasons = {}
    for entry in contract.get("entries", ()):
        module = str(entry.get("module", "")).replace("\\", "/")
        missing = [path for path in entry.get("missing", ())
                   if not (PROJECT_ROOT / path).exists()]
        if module and missing:
            reasons[module] = str(
                entry.get("reason") or
                "missing operator-evidence fixture: " + ", ".join(missing))
    if not reasons:
        return
    for item in items:
        module = item.nodeid.split("::", 1)[0].replace("\\", "/")
        reason = reasons.get(module)
        if reason:
            item.add_marker(pytest.mark.skip(reason=reason))
