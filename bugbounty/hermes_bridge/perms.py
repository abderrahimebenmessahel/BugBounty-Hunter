"""bugbounty.hermes_bridge.perms — the bridge directory's real trust boundary.

The bridge is a *file protocol*: the GUI writes ``start_request.json``,
``input_queue.jsonl`` and ``stop_request.json``; the daemon reads them and
launches a Hermes REPL with the operator's credentials. Whoever can write those
files can therefore **inject or replay arbitrary commands into the operator's
session** — the session is not a separate trust domain, so the boundary is the
filesystem.

That only holds if the directory's ACL is scoped to the operator. This module
checks that claim against the actual deployment instead of assuming it, and
fails closed when the claim does not hold.

Why a check rather than a repair
--------------------------------
Repairing an ACL from inside the process is the wrong shape for this project:
``icacls /inheritance:r`` removes inherited ACEs (an empty DACL denies
everyone, including the operator), the localized account names emitted by
``icacls`` are code-page sensitive, and silently rewriting a directory's
security descriptor on the operator's disk is not something a daemon should do
unasked. So this module *detects* the misconfiguration and refuses to start,
with the exact remediation, and offers an explicit opt-in repair for the
operator to run deliberately.

Pure read-only inspection is the default: nothing here changes a permission
unless :func:`restrict_bridge_dir` is called on purpose.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

#: Well-known principals that are always acceptable: the operator's own
#: account, SYSTEM, the local Administrators alias and Creator Owner.
WELL_KNOWN: Tuple[str, ...] = (
    "SY",                    # SYSTEM (alias)
    "BA",                    # Builtin\Administrators (alias)
    "S-1-5-18",              # SYSTEM
    "S-1-5-32-544",          # Administrators
    "S-1-3-0",               # Creator Owner
)

#: ACE access masks that grant any write, upper-cased for comparison.
#: GENERIC_WRITE (0x40000000) and its SDDL letter form (GW) are included:
#: an ACE granting only the generic right is a real writer the old set
#: missed, and a missed writer is a trust boundary read as clean.
_WRITE_MASKS = frozenset({
    "0X1301BF",   # Modify
    "0X201BF",
    "0X1F01FF",   # Full Control (filesystem)
    "0X1201BF",
    "0X40000000",  # GENERIC_WRITE
    "FA", "FW", "GA", "WD", "WO", "AD", "WE", "GW",
})

#: ``;;;SID`` at the end of an ACE body. The captured ACE has no surrounding
#: parentheses (``findall`` strips them), so the SID is anchored at the end.
_ACE_SID_RE = re.compile(r";;;([A-Za-z0-9\-]+)$")
#: A full user SID (five or more sub-authorities).
_USER_SID_RE = re.compile(r"^S-1-5-\d+(?:-\d+){4,}$")


@dataclass(frozen=True)
class Principal:
    """One ACE principal with write access and where it came from."""

    sid: str
    inherited: bool
    write: bool

    @property
    def is_well_known(self) -> bool:
        return self.sid in WELL_KNOWN

    @property
    def label(self) -> str:
        return "SYSTEM" if self.sid in ("SY", "S-1-5-18") else (
            "Administrators" if self.sid in ("BA", "S-1-5-32-544") else self.sid)


@dataclass(frozen=True)
class PermsReport:
    """The bridge directory's actual ACL state."""

    path: str
    available: bool
    owner_sid: str = ""
    principals: Tuple[Principal, ...] = ()
    foreign_writers: Tuple[Principal, ...] = ()
    operator_scoped: bool = False
    # True only when an ACL inspection actually RAN.  An unavailable report
    # is NOT a clean report: on a host where the inspection should work but
    # could not, the caller must fail closed, not treat "unknown" as "safe".
    checked: bool = False
    reasons: Tuple[str, ...] = ()
    remediation: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "available": self.available,
            "owner_sid": self.owner_sid,
            "operator_scoped": self.operator_scoped,
            "foreign_writers": [
                {"sid": p.sid, "label": p.label, "inherited": p.inherited}
                for p in self.foreign_writers],
            "reasons": list(self.reasons),
            "remediation": self.remediation,
            "error": self.error,
        }


def _current_user_sid() -> str:
    """This process's own SID, ASCII-safe (never a localized account name)."""
    try:
        result = subprocess.run(["whoami", "/user"], capture_output=True)
        text = result.stdout.decode("mbcs", errors="replace")
        found = re.findall(r"S-1-5-\d+(?:-\d+){4,}", text)
        if found:
            return found[-1]
    except Exception:
        pass
    return ""


def _sddl_for(path: Path) -> str:
    """The directory's security descriptor in SDDL, via ``icacls /save``.

    The saved file is UTF-16LE and contains plain ASCII SDDL, so parsing it
    avoids the code-page-sensitive localized account names that ``icacls``
    prints to the console.
    """
    save = path.with_name("%s.acl-probe-%d.tmp" % (path.name, os.getpid()))
    try:
        result = subprocess.run(["icacls", str(path), "/save", str(save)],
                                capture_output=True)
        if result.returncode != 0 or not save.is_file():
            return ""
        return save.read_bytes().decode("utf-16", errors="replace")
    except Exception:
        return ""
    finally:
        try:
            save.unlink()
        except OSError:
            pass


def _parse_aces(sddl: str) -> List[Tuple[str, bool, bool]]:
    """``(sid, inherited, write)`` for each ALLOW ACE in a DACL string.

    Only ``A`` (allow) ACEs count: a ``D`` (deny) ACE's mask names what it
    BLOCKS, so counting it as a writer reported a foreign writer the
    directory does not have and could lock a legitimate setup out.
    """
    match = re.search(r"D:([A-Z]*)((?:\([^)]*\))*)", sddl)
    if not match:
        return []
    inherited_flag = match.group(1)
    body = match.group(2)
    aces: List[Tuple[str, bool, bool]] = []
    for ace in re.findall(r"\(([^()]*)\)", body):
        sid_match = _ACE_SID_RE.search(ace)
        if not sid_match:
            continue
        sid = sid_match.group(1)
        inherited = "AI" in inherited_flag or ";ID;" in ace
        # access mask is the third field; the ACE type is the first
        fields = ace.split(";")
        ace_type = fields[0].strip().upper() if fields else ""
        if ace_type not in ("A", ""):
            # deny/audit/alarm ACEs grant nothing
            continue
        mask = fields[2] if len(fields) > 2 else ""
        write = mask.upper() in _WRITE_MASKS
        aces.append((sid, inherited, write))
    return aces


def inspect_bridge_dir(bridge: str | os.PathLike) -> PermsReport:
    """Read-only: which principals can write the bridge directory?

    Never mutates anything. On a non-Windows host, or when ``icacls`` is
    unavailable, reports ``available: False`` with the reason rather than
    guessing.
    """
    path = Path(bridge)
    if sys.platform != "win32":
        return PermsReport(
            path=str(path), available=False, operator_scoped=True,
            reasons=("ACL inspection is Windows-only; this host is %r"
                     % sys.platform),
            remediation="No action needed on this platform.")

    owner = _current_user_sid()
    sddl = _sddl_for(path)
    if not sddl:
        return PermsReport(
            path=str(path), available=False, owner_sid=owner,
            operator_scoped=True,
            reasons=("could not read the directory's security descriptor "
                     "(icacls unavailable, or the path does not exist)"),
            remediation=("Create the bridge directory first, or re-run with "
                          "administrator rights."))

    principals: List[Principal] = []
    for sid, inherited, write in _parse_aces(sddl):
        if not write:
            continue
        principals.append(Principal(sid=sid, inherited=inherited,
                                    write=write))

    foreign: List[Principal] = []
    reasons: List[str] = []
    for principal in principals:
        if principal.is_well_known:
            continue
        if owner and principal.sid == owner:
            continue
        # A SID belonging to the same machine+domain as the operator but a
        # different account is still another principal.
        if owner and principal.sid.startswith(owner.rsplit("-", 1)[0]) \
                and _USER_SID_RE.match(principal.sid):
            reasons.append(
                "another account on this machine can write the bridge "
                "directory: %s (inherited=%s)"
                % (principal.sid, principal.inherited))
        else:
            reasons.append(
                "a foreign principal can write the bridge directory: %s "
                "(inherited=%s)" % (principal.sid, principal.inherited))
        foreign.append(principal)

    scoped = not foreign
    if scoped:
        remediation = ""
    else:
        remediation = (
            "Remove write access for every principal except your own account "
            "(%s), SYSTEM and Administrators. On Windows: "
            "icacls \"%s\" /inheritance:d "
            "then icacls \"%s\" /remove:g <principal> for each listed SID. "
            "Do not run the daemon until the directory is scoped, because "
            "any principal that can write start_request.json or "
            "input_queue.jsonl can inject commands into the operator "
            "session." % (owner or "<your account>", path, path))

    return PermsReport(
        path=str(path), available=True, owner_sid=owner,
        principals=tuple(principals), foreign_writers=tuple(foreign),
        operator_scoped=scoped, checked=True,
        reasons=tuple(reasons), remediation=remediation)


# --------------------------------------------------------------------------


def restrict_bridge_dir(bridge: str | os.PathLike,
                        dry_run: bool = True) -> PermsReport:
    """The explicit repair, opt-in only.

    Disables inheritance (keeping the current ACEs as explicit copies) and
    removes write access for every principal except the operator, SYSTEM and
    Administrators. ``dry_run`` reports what would change without touching
    anything; the caller must pass ``dry_run=False`` to apply it.

    Why .NET rather than ``icacls``: ``icacls /remove:g`` cannot resolve a raw
    SID (1332 ERROR_NONE_MAPPED), ``icacls /inheritance:r`` removes the
    inherited ACEs entirely (an empty DACL denies the operator too), and
    ``Set-Acl`` writes the SACL as well so it needs ``SeSecurityPrivilege``.
    ``Get-Acl`` + ``RemoveAccessRule`` + ``[Directory]::SetAccessControl``
    addresses the ACEs by SID, writes only the DACL, and needs no privilege.
    """
    path = Path(bridge)
    report = inspect_bridge_dir(path)
    if not report.available:
        return report
    targets = [p.sid for p in report.foreign_writers]
    if dry_run:
        return PermsReport(
            path=report.path, available=True, owner_sid=report.owner_sid,
            principals=report.principals,
            foreign_writers=report.foreign_writers,
            operator_scoped=report.operator_scoped,
            reasons=tuple(report.reasons),
            remediation=("DRY RUN — would disable inheritance and remove "
                         "write access for: %s" % (", ".join(targets) or "none")))
    if not targets:
        return report

    # Inherited ACEs cannot be removed in place: RemoveAccessRule only touches
    # explicit entries. Disable inheritance first — `/inheritance:d` keeps the
    # current ACEs as explicit copies, so nothing is lost, and it also stops
    # the (unsafe) parent from re-injecting them.
    try:
        subprocess.run(["icacls", str(path), "/inheritance:d"],
                       capture_output=True, timeout=30)
    except Exception:
        pass

    script = _REMOVE_SCRIPT.replace("__PATH__", str(path).replace("'", "''")) \
                           .replace("__ME__", report.owner_sid)
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             script], capture_output=True, timeout=60)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return PermsReport(
            path=report.path, available=True, owner_sid=report.owner_sid,
            principals=report.principals, foreign_writers=report.foreign_writers,
            operator_scoped=report.operator_scoped, reasons=tuple(report.reasons),
            remediation=report.remediation,
            error="repair failed: %s" % exc)
    if result.returncode != 0:
        stderr = result.stderr.decode("mbcs", errors="replace")
        return PermsReport(
            path=report.path, available=True, owner_sid=report.owner_sid,
            principals=report.principals, foreign_writers=report.foreign_writers,
            operator_scoped=report.operator_scoped, reasons=tuple(report.reasons),
            remediation=report.remediation,
            error="repair failed (rc=%s): %s" % (result.returncode,
                                                 stderr.strip()[:400]))
    # The removal script reports what it dropped; surface it on the report.
    stdout = result.stdout.decode("mbcs", errors="replace").strip()
    after = inspect_bridge_dir(path)
    return PermsReport(
        path=after.path, available=True, owner_sid=after.owner_sid,
        principals=after.principals, foreign_writers=after.foreign_writers,
        operator_scoped=after.operator_scoped, reasons=tuple(after.reasons),
        remediation=stdout or after.remediation)


#: Removes every write ACE that is neither the operator nor a well-known
#: principal, then pushes the DACL back. Substitution is plain replacement so
#: the PowerShell format placeholders survive.
_REMOVE_SCRIPT = r"""
$p = '__PATH__'
$me = '__ME__'
$well = @('SY','BA','S-1-5-18','S-1-5-32-544','S-1-3-0')
$acl = Get-Acl -Path $p
$removed = @()
foreach ($a in @($acl.Access)) {
  $sid = try { $a.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $a.IdentityReference.Value }
  $isWrite = ($a.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Modify) -ne 0 -or
             ($a.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne 0
  if ($isWrite -and $sid -ne $me -and $well -notcontains $sid) {
    [void]$acl.RemoveAccessRule($a)
    $removed += $sid
  }
}
# Re-assert the operator's own ACE explicitly. RemoveAccessRule can leave the
# surviving ACEs carrying an inherited-only flag, which on some parents does
# not grant the operator write on the directory itself.
$sidObj = New-Object System.Security.Principal.SecurityIdentifier($me)
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
  $sidObj, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
$acl.AddAccessRule($rule)
[System.IO.Directory]::SetAccessControl($p, $acl)
Write-Output ("REMOVED`t" + ($removed -join ','))
"""
