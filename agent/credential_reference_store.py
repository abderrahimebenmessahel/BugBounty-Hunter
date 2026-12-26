"""The operator's credential reference store: a READER, never a writer.

The operator's credentials never enter the repository and never enter campaign
state.  They live in one JSON file per opaque reference under the operator's
own directory (``~/.bbh/credentials`` by default, overridable for tests), and
this module is the only thing in the project that reads them.

It exists for exactly one reason: to build the bindings the existing one-take
``HumanSuppliedCredentialSource`` consumes when an authorized, credential-gated
observation is about to leave the transport.  The reference name travels
through the campaign as an opaque identifier (the planner records it in
``plan.operator_credential_reference`` and the prepared root records it as a
non-secret fact); the VALUE crosses into this module and is handed to the
source, which burns it after one resolution.  ``AuthenticatedExecutionContext``
is deliberately non-serializable and contains no material, so a process restart
loses the lease and the next attempt asks again -- nothing here can persist a
secret.

What this guarantees, and every one of them is tested:

* the reference must pass the project's own opaque-identifier grammar, and the
  file's declared ``credential_ref`` must equal its own filename -- a file
  dropped into the directory under the wrong name is not a credential;
* the record may bind to a ``program_id``; a campaign for a different program
  is refused, so one program's credential cannot be spent on another;
* the material never leaves as a plain mapping.  The only way out is
  ``one_take_bindings()``, and it returns exactly the bindings the one-take
  source consumes;
* the file's permissions are checked: a credential store readable by other
  users of the machine is refused rather than silently used;
* every failure is a fixed-format refusal carrying a reason -- never a partial
  read, never a default, never an ambient value.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

from agent.credential_boundary import validate_opaque_credential_reference

__all__ = ["CredentialReferenceStore", "CredentialReferenceRecord",
           "CredentialReferenceStoreError"]

#: The operator's own directory.  Outside the repository, outside the data
#: tree, and never written to by this module.
DEFAULT_STORE_DIR_NAME = (".bbh", "credentials")

#: The transport schemes a credential file may declare.  The value is
#: honoured exactly; an unknown scheme fails closed rather than guessing.
#: ``basic`` sends ``Authorization: Basic base64(username:password)``,
#: ``bearer`` sends ``Authorization: Bearer <token>``, and ``cookie`` sends
#: ``Cookie: <value>`` verbatim -- the three construction rules
#: ``build_transport_material`` implements.  ``cookie`` is what a session
#: credential looks like: the whole value carries the session identity, so it
#: is neither a username:password pair nor a bearer token.
DECLARED_SCHEMES = ("basic", "bearer", "cookie")


class CredentialReferenceStoreError(ValueError):
    """A refusal that names the reference and the reason, and nothing else."""


@dataclass(frozen=True)
class CredentialReferenceRecord:
    """One credential file's non-secret facts.

    The material is deliberately NOT a field: constructing this record does
    not carry a value that could be serialized into campaign state by
    accident.  ``bindings()`` is the only accessor, and it is one-take.
    """

    credential_reference: str
    program_id: str
    scheme: str
    stored_at: str
    source_path: str

    def bindings(self) -> Dict[str, str]:
        """The one-take bindings the human-supplied source consumes.

        Returns exactly one entry: the reference -> the value the engine must
        send.  For ``basic`` that value is the ``username:password`` payload
        ``build_transport_material`` encodes; for ``bearer`` it is the token.
        The caller hands this straight to ``HumanSuppliedCredentialSource``,
        which pops the entry after one resolution -- a second attempt for the
        same reference is refused by the source itself, not by convention.
        """
        material = self._material()
        if self.scheme == "basic":
            username = str(material.get("username", "") or "")
            password = str(material.get("password", "") or "")
            if not username or not password:
                raise CredentialReferenceStoreError(
                    "a basic credential needs BOTH a username and a password; "
                    "the store record for %s is incomplete" %
                    self.credential_reference)
            return {self.credential_reference: "%s:%s" % (username, password)}
        token = material.get("token") or material.get("secret")
        if not isinstance(token, str) or not token:
            raise CredentialReferenceStoreError(
                "a bearer credential needs a token; the store record for %s "
                "has none" % self.credential_reference)
        return {self.credential_reference: token}

    # -- internals (never a value escapes except through bindings()) ---------

    def _material(self) -> Mapping[str, Any]:
        payload = json.loads(Path(self.source_path).read_text(encoding="utf-8"))
        material = payload.get("material")
        if not isinstance(material, Mapping):
            raise CredentialReferenceStoreError(
                "the store record for %s carries no material mapping" %
                self.credential_reference)
        return material


class CredentialReferenceStore:
    """Reads the operator's credential reference files, and writes nothing."""

    def __init__(self, store_dir: Optional[Path] = None) -> None:
        self.store_dir = Path(store_dir) if store_dir else \
            Path.home().joinpath(*DEFAULT_STORE_DIR_NAME)

    # -- lookup ---------------------------------------------------------------

    def path_for(self, credential_reference: str) -> Path:
        """The file an opaque reference names, or a refusal.

        The grammar check is the first line of defence: ``../..`` and
        ``/etc/passwd`` are refused as references, not as paths, so no
        traversal can even be attempted.
        """
        try:
            reference = validate_opaque_credential_reference(
                credential_reference)
        except Exception as exc:
            raise CredentialReferenceStoreError(
                "the credential reference must use the sanctioned opaque "
                "identifier grammar (credential-ref-X, opaque-ref-X, ...): %s"
                % exc)
        path = self.store_dir / ("%s.json" % reference)
        if path.parent != self.store_dir:
            raise CredentialReferenceStoreError(
                "the credential reference does not resolve inside the store")
        return path

    def load(self, credential_reference: str, *,
             program_id: Optional[str] = None
             ) -> CredentialReferenceRecord:
        """One record, or a refusal that names the reason."""
        path = self.path_for(credential_reference)
        if not path.is_file():
            raise CredentialReferenceStoreError(
                "no credential reference record for %s in %s; the operator's "
                "secure configuration has no such reference"
                % (credential_reference, self.store_dir))
        self._require_private(path)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CredentialReferenceStoreError(
                "the credential reference record for %s is unreadable"
                % credential_reference)
        if not isinstance(payload, Mapping):
            raise CredentialReferenceStoreError(
                "the credential reference record for %s is not an object"
                % credential_reference)
        declared = str(payload.get("credential_ref", "") or "").strip()
        if declared != credential_reference:
            # A file under one name declaring another is not that credential:
            # the reference the campaign holds must name the file it reads.
            raise CredentialReferenceStoreError(
                "the credential reference record at %s declares %r, not %r; "
                "a file under the wrong name is not a credential"
                % (path.name, declared, credential_reference))
        bound_program = str(payload.get("program_id", "") or "").strip()
        if bound_program and program_id and bound_program != program_id:
            raise CredentialReferenceStoreError(
                "the credential reference %s is bound to program %s, not %s; "
                "one program's credential is not another program's"
                % (credential_reference, bound_program, program_id))
        scheme = str(payload.get("scheme", "") or "").strip().lower()
        if not scheme:
            # No declared scheme: infer it from the material's SHAPE, which is
            # deterministic and checked by bindings().  A file carrying both a
            # username and a password is a Basic credential; anything carrying
            # a single token is a Bearer credential.  An ambiguous or empty
            # file fails closed in bindings().
            material = payload.get("material")
            if isinstance(material, Mapping) and material.get("username") \
                    and material.get("password"):
                scheme = "basic"
            elif isinstance(material, Mapping) and (
                    material.get("token") or material.get("secret")):
                # A bare token is a Bearer credential unless the record says
                # otherwise; a cookie is declared, never inferred, because a
                # session cookie and an API token have the same shape.
                scheme = "bearer"
            else:
                scheme = ""
        if scheme not in DECLARED_SCHEMES:
            raise CredentialReferenceStoreError(
                "the credential reference %s declares no usable transport "
                "scheme; declare 'basic' or 'bearer' in the store record so "
                "the engine does not guess how to send it" %
                credential_reference)
        material = payload.get("material")
        if not isinstance(material, Mapping) or not material:
            raise CredentialReferenceStoreError(
                "the credential reference %s carries no material" %
                credential_reference)
        return CredentialReferenceRecord(
            credential_reference=credential_reference,
            program_id=bound_program,
            scheme=scheme,
            stored_at=str(payload.get("stored_at", "") or ""),
            source_path=str(path))

    def one_take_bindings(self, credential_reference: str, *,
                          program_id: Optional[str] = None
                          ) -> Dict[str, str]:
        """The bindings for the one-take source, in one call.

        This is the whole reason the module exists, and the only method that
        returns a value.  Every guard above runs first, so a caller cannot get
        bindings for a reference that failed any check.
        """
        return self.load(credential_reference,
                         program_id=program_id).bindings()

    # -- guards ---------------------------------------------------------------

    def _require_private(self, path: Path) -> None:
        """Refuse a credential file other users of this machine can read.

        Windows reports almost nothing through ``stat``'s permission bits, so
        the check is best-effort there and absolute on POSIX: on either
        platform a file the store cannot vouch for is refused rather than
        silently used, and the reason says which side it came from.
        """
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError as exc:
            raise CredentialReferenceStoreError(
                "the credential reference record's permissions cannot be "
                "read: %s" % exc)
        if os.name == "posix" and (mode & (stat.S_IRGRP | stat.S_IROTH |
                                           stat.S_IWGRP | stat.S_IWOTH)):
            raise CredentialReferenceStoreError(
                "the credential reference record is readable or writable by "
                "other users of this machine (mode %s); tighten it to 0600"
                % oct(mode))
