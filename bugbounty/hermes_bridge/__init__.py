"""bugbounty.hermes_bridge — the Hermes operator bridge.

This package lets the BugBounty-Hunter operator GUI drive a **Hermes Agent
interactive session** (the same agent that runs the rotation prompt) from
inside the project's own interface: one button starts the session, its output
streams live into a console view, and every blocker (an API key, an email
verification, an authorization) is answered in an input box in that same view.

Layering — read this before changing anything here:

    bugbounty/cli/commands/gui.py   spawns the daemon (the ONLY place a
                                    subprocess is created; it is the CLI, not
                                    the GUI package)
              │
              ▼  files only — no sockets, no imports across the boundary
    bugbounty/hermes_bridge/daemon.py   owns the PTY + the Hermes child
              │
              ▼  files only
    bugbounty/hermes_bridge/state.py    pure JSON state: read by the GUI
                                        routes in bugbounty/gui/api.py,
                                        written by the daemon
              │
              ▼  same-origin loopback fetch, through api.js only
    bugbounty/gui/static/js/views/hermes-operator.js

``state.py`` is deliberately dependency-free (stdlib only, no subprocess, no
network, no winpty): it is the single module the protected ``bugbounty/gui``
package imports, so ``forbidden_imports()`` stays honest — the GUI process
never gains the ability to spawn anything. The daemon is the only process
that holds that capability, and it holds it because the operator prompt
(``PROMPT_2_ROTATION-7``) grants the Hermes operator full execution authority.

Credential discipline (operator prompt §1.10): the prompt text is never
persisted (only a one-line label), and input the operator types is redacted
out of the output log by the daemon before it is written to disk.
"""

from bugbounty.hermes_bridge.state import (
    SESSION_STOPPED,
    SESSION_ERROR,
    SESSION_IDLE,
    SESSION_INPUT_WAITING,
    SESSION_RUNNING,
    SESSION_STARTING,
    append_input,
    bridge_dir,
    new_state,
    pending_inputs,
    prompt_label,
    read_output_tail,
    read_state,
    reset_input_queue,
    rotate_output,
    strip_ansi,
    take_start_request,
    take_stop_request,
    write_start_request,
    write_state,
    write_stop_request,
)

__all__ = [
    "SESSION_IDLE",
    "SESSION_STARTING",
    "SESSION_RUNNING",
    "SESSION_INPUT_WAITING",
    "SESSION_STOPPED",
    "SESSION_ERROR",
    "bridge_dir",
    "new_state",
    "read_state",
    "write_state",
    "rotate_output",
    "strip_ansi",
    "read_output_tail",
    "append_input",
    "pending_inputs",
    "reset_input_queue",
    "write_start_request",
    "take_start_request",
    "write_stop_request",
    "take_stop_request",
    "prompt_label",
]
