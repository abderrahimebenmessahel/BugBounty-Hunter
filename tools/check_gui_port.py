"""Pre-flight: is the GUI's loopback port free, and if not, what is holding it?

The launchers call this before starting the server, so a port conflict is a
diagnostic the operator reads instead of a stack trace from a bind failure.
It touches nothing but the local port:

    python tools/check_gui_port.py [--port 7431]

Exit codes: 0 free, 1 in use (with a diagnostic on stdout), 2 bad arguments.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path


def check_port(port: int, host: str = "127.0.0.1") -> Dict[str, object]:
    """Whether the loopback port can be bound, and the evidence either way.

    A successful bind-and-close is the proof that the port is free: anything
    weaker (a DNS lookup, a connect attempt) would answer a different
    question than the one the server faces.
    """
    result: Dict[str, object] = {"port": port, "host": host, "free": False,
                                 "detail": ""}
    if not 1 <= port <= 65535:
        result["detail"] = "port %d is outside 1-65535" % port
        return result
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # A plain bind, with no SO_REUSEADDR: the question is whether the
        # port can be taken *now*, and a reuse-allowing option would answer
        # a different question than the one the server faces.
        sock.bind((host, port))
        result["free"] = True
        result["detail"] = ("port %d can be bound on %s: the GUI can listen "
                            "there" % (port, host))
    except OSError as exc:
        result["detail"] = (
            "port %d on %s is already in use (%s). Another BugBounty-Hunter "
            "GUI or another program holds it. Stop that process, or pass a "
            "different port: gui.ps1 --port <other>" % (port, host, exc))
    finally:
        sock.close()
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=7431,
                        help="the port the GUI would bind (default 7431)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="the loopback host (default 127.0.0.1)")
    parser.add_argument("--json", action="store_true",
                        help="emit the result as JSON")
    args = parser.parse_args(argv)
    result = check_port(args.port, args.host)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    elif result["free"]:
        print(result["detail"])
    else:
        print("PORT CONFLICT: %s" % result["detail"], file=sys.stderr)
        print(result["detail"])
    return 0 if result["free"] else 1


if __name__ == "__main__":
    sys.exit(main())
