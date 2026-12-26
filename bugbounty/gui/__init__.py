"""Operator GUI for BugBounty-Hunter.

This package is a *presentation and operator* layer.  It is not a security
authority and it is architecturally incapable of becoming one:

* it imports no network client (no ``urllib``, ``http.client``, ``requests``)
  and no subprocess module anywhere in the package;
* it never constructs an authorization envelope, never widens a scope, never
  increases a budget and never records an approval — those objects are built
  by the existing deterministic services, or supplied out of band by the
  operator;
* it never constructs a Phase 31 ``LiveValidationRunner``, so the single
  controlled execution route cannot be bypassed or duplicated;
* the only socket the package opens is the loopback listener in
  :mod:`bugbounty.gui.server`, bound to ``127.0.0.1`` only.

See ``GUI_ARCHITECTURE.md`` for the layering, routes and security rules.
"""

from bugbounty import __version__

GUI_VERSION = __version__
GUI_SCHEMA_VERSION = "bbh-operator-gui-v1"

__all__ = ["GUI_VERSION", "GUI_SCHEMA_VERSION"]
