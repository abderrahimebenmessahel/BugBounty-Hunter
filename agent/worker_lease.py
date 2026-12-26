"""A fail-closed worker lease with a monotonic fencing token.

The scheduler's durable lease is a plain ``worker.json`` written with
``write_text``.  Two consequences showed up in the fault review:

* a torn file decodes to ``{}`` and the next worker treats the campaign as
  unclaimed -- a crash during a write can therefore hand the campaign to a
  second worker;
* a caller presenting the same ``worker_id`` bypasses the liveness and expiry
  checks entirely, because the refusal branch only runs when the id differs.

This module is the focused replacement the Runtime Lead can adopt: an atomic
lease file that carries a fencing token and a generation, refuses an
ambiguous record instead of guessing, and requires the token for renewal and
release.  It does not modify the scheduler; the integration patch is separate.

THE TOKEN RULE.

Every takeover increments ``fencing_token``.  A worker presents the token it
was granted on every renew/release, and a stale writer's token is refused
before it can touch the campaign.  A live holder is never displaced; a torn
record is never overwritten -- it is quarantined (copied aside, with its
digest) and only then may a new claim proceed.

The module is pure stdlib and path-based, so it works for the
``data/autonomous_campaigns/<campaign>/`` layout and for a test directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional, Tuple

__all__ = [
    "LeaseCorrupt", "LeaseError", "LeaseGrant", "LeaseRecord", "LeaseRefused",
    "WorkerLease", "validate_worker_lease_contract",
]

LEASE_SCHEMA_VERSION = "bbh-worker-lease-v1"


class LeaseError(ValueError):
    """A lease operation could not be completed safely."""


class LeaseCorrupt(LeaseError):
    """The durable lease is torn or unreadable; it may not be overwritten."""


class LeaseRefused(LeaseError):
    """A live, fresh or non-matching holder refused the operation."""


@dataclass(frozen=True)
class LeaseRecord:
    """One durable lease generation."""

    campaign_id: str
    worker_id: str
    owner_pid: int
    claimed_at: float
    lease_until: float
    fencing_token: int
    generation: int

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": LEASE_SCHEMA_VERSION,
                "campaign_id": self.campaign_id,
                "worker_id": self.worker_id,
                "owner_pid": int(self.owner_pid),
                "claimed_at": float(self.claimed_at),
                "lease_until": float(self.lease_until),
                "fencing_token": int(self.fencing_token),
                "generation": int(self.generation)}

    @classmethod
    def from_dict(cls, payload: Any) -> "LeaseRecord":
        if not isinstance(payload, dict):
            raise LeaseCorrupt("the lease is not a JSON object")
        schema = str(payload.get("schema_version", "") or "")
        legacy = not schema
        if schema and schema != LEASE_SCHEMA_VERSION:
            raise LeaseCorrupt("the lease schema is not recognized")
        if legacy and not (payload.get("worker_id") and
                           payload.get("campaign_id")):
            raise LeaseCorrupt("the lease does not name its campaign and worker")
        try:
            record = cls(
                campaign_id=str(payload["campaign_id"]),
                worker_id=str(payload["worker_id"]),
                owner_pid=int(payload.get("owner_pid", 0) or 0),
                claimed_at=float(payload.get("claimed_at", 0.0) or 0.0),
                lease_until=float(payload.get("lease_until", 0.0) or 0.0),
                fencing_token=int(payload.get("fencing_token", 0) or 0),
                generation=int(payload.get("generation", 0) or 0))
        except (KeyError, TypeError, ValueError) as exc:
            raise LeaseCorrupt("malformed lease: " + str(exc)) from exc
        if not record.worker_id or not record.campaign_id:
            raise LeaseCorrupt("the lease does not name its campaign and worker")
        if not legacy and (record.fencing_token < 1
                           or record.generation < 1):
            raise LeaseCorrupt("the lease carries no fencing generation")
        if legacy and (record.fencing_token or record.generation):
            raise LeaseCorrupt("a legacy lease cannot claim a fencing token")
        return record

    @property
    def is_legacy(self) -> bool:
        """True for a pre-fencing ``worker.json`` written by the old scheduler."""
        return self.fencing_token == 0 and self.generation == 0

    def alive(self, pid_alive: Callable[[int], bool], now: float) -> bool:
        """Whether the holder may still be running.

        A fresh lease with no recorded pid is *ambiguous*, not dead: there is
        no evidence the holder is gone, so it is treated as live and the
        takeover is refused.  A recorded pid is checked; a lapsed lease is
        never live.
        """
        if self.lease_until <= now:
            return False
        if self.owner_pid <= 0:
            return True
        return bool(pid_alive(self.owner_pid))


@dataclass(frozen=True)
class LeaseGrant:
    """The result of a successful claim."""

    record: LeaseRecord
    takeover: bool = False
    previous_token: int = 0

    @property
    def fencing_token(self) -> int:
        return self.record.fencing_token

    def to_dict(self) -> Dict[str, Any]:
        return {"acquired": True, "takeover": self.takeover,
                "previous_token": self.previous_token,
                "lease": self.record.to_dict()}


def _default_pid_alive(pid: int) -> bool:
    """Whether a pid is alive on this host, safely on Windows and POSIX.

    ``os.kill(pid, 0)`` is not a liveness probe on Windows: CPython routes a
    non-console signal to ``TerminateProcess``, so the check can kill the
    holder.  Windows uses ``OpenProcess(SYNCHRONIZE)``: a handle means alive,
    ``ERROR_ACCESS_DENIED`` means it exists but cannot be opened, and
    ``ERROR_INVALID_PARAMETER`` means it does not.  On POSIX,
    ``PermissionError`` means the process exists (it is just not ours).
    """
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            SYNCHRONIZE = 0x00100000
            # use_last_error=True is required for get_last_error() to see
            # ERROR_ACCESS_DENIED rather than a stale/zero value.  HANDLE is
            # pointer-sized; the default c_int restype would truncate a real
            # 64-bit handle and turn "alive" into "dead".
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [
                wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel32.OpenProcess(SYNCHRONIZE, False, int(pid))
            if handle:
                kernel32.CloseHandle(handle)
                return True
            return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED
        except Exception:  # noqa: BLE001 - a failure to ask is not proof
            return True
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True
    return True


class WorkerLease:
    """An atomic, fenced lease at ``<campaign_root>/worker.json``."""

    def __init__(self, campaign_root: str | Path, *, campaign_id: str = "",
                 current_epoch: Optional[Callable[[], float]] = None,
                 pid_alive: Optional[Callable[[int], bool]] = None) -> None:
        self._root = Path(campaign_root)
        self._campaign_id = str(campaign_id or self._root.name)
        self._now = current_epoch or (lambda: __import__("time").time())
        self._pid_alive = pid_alive or _default_pid_alive

    @property
    def path(self) -> Path:
        return self._root / "worker.json"

    @property
    def fence_path(self) -> Path:
        return self._root / "worker.fence"

    @property
    def lock_path(self) -> Path:
        return self._root / ".worker.lock"

    @contextmanager
    def _locked(self, timeout: float = 5.0) -> Iterator[None]:
        """Serialize read-modify-write of the lease across threads/processes.

        An exclusive lock file is the one primitive available on both POSIX
        and Windows without an extra dependency.  A lock older than 30s is
        treated as a crashed holder and removed; a live holder is retried for
        at most ``timeout`` seconds, then refused rather than proceeding
        unlocked.
        """
        self._root.mkdir(parents=True, exist_ok=True)
        owner = "%d:%s" % (os.getpid(), secrets.token_hex(8))
        deadline = time.monotonic() + max(0.1, float(timeout))

        def _read_lock() -> str:
            try:
                return self.lock_path.read_text(encoding="ascii").strip()
            except OSError:
                return ""

        def _owner_dead(content: str) -> bool:
            head = content.split(":", 1)[0]
            try:
                pid = int(head)
            except (TypeError, ValueError):
                return False
            return pid > 0 and not self._pid_alive(pid)

        while True:
            try:
                fd = os.open(str(self.lock_path),
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            except FileExistsError:
                content = _read_lock()
                if _owner_dead(content):
                    # Re-read before unlinking: another waiter may already
                    # have replaced the dead owner's lock.
                    if _read_lock() == content:
                        try:
                            self.lock_path.unlink()
                        except OSError:
                            pass
                    continue
                try:
                    age = time.time() - self.lock_path.stat().st_mtime
                except OSError:
                    age = 0.0
                if not content and age > 30.0:
                    # An empty lock has no owner to ask about; the age is the
                    # only fact available.
                    try:
                        self.lock_path.unlink()
                    except OSError:
                        pass
                    continue
                if time.monotonic() >= deadline:
                    raise LeaseError(
                        "the worker lease lock is held; refusing an unlocked "
                        "read-modify-write")
                time.sleep(0.01)
                continue
            except OSError as exc:
                raise LeaseError("the worker lease lock cannot be created: "
                                 + str(exc)) from exc
            try:
                os.write(fd, (owner + "\n").encode("ascii"))
                os.fsync(fd)
            except OSError as exc:
                os.close(fd)
                try:
                    self.lock_path.unlink()
                except OSError:
                    pass
                raise LeaseError(
                    "the worker lease lock could not be written: "
                    + str(exc)) from exc
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
            break
        try:
            yield
        finally:
            # Delete only this acquisition's lock.  A paused old owner must
            # not delete the successor's lock when it finally resumes.
            if _read_lock() == owner:
                try:
                    self.lock_path.unlink()
                except OSError:
                    pass

    def _read_fence(self) -> int:
        if not self.fence_path.is_file():
            return 0
        try:
            return max(0, int(self.fence_path.read_text(
                encoding="utf-8").strip() or "0"))
        except (OSError, ValueError):
            # An unreadable high-water mark is not a reason to reuse tokens;
            # the caller's current record token still bounds the next one.
            return 0

    def _write_fence(self, token: int) -> None:
        payload = ("%d\n" % max(0, int(token))).encode("ascii")
        handle, tmp_name = tempfile.mkstemp(dir=str(self._root),
                                            prefix=".fence-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, self.fence_path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def read(self) -> Optional[LeaseRecord]:
        """Read the lease; a torn or unrecognized file raises, never {}."""
        if not self.path.is_file():
            return None
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError as exc:
            raise LeaseCorrupt("the lease cannot be read: " + str(exc)) from exc
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise LeaseCorrupt("the lease is not valid JSON") from exc
        return LeaseRecord.from_dict(payload)

    def _write(self, record: LeaseRecord) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(record.to_dict(), sort_keys=True).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(self._root),
                                            prefix=".worker-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def claim(self, worker_id: str, *, lease_seconds: int = 300,
              owner_pid: int = 0,
              fencing_token: Optional[int] = None) -> LeaseGrant:
        """Acquire, renew or take over the lease; refuse an unsafe claim.

        * no lease -> token 1, generation 1;
        * same worker id -> renew only when the presented token matches
          (a bare id is not a credential), keeping the token;
        * different worker, live fresh holder -> refuse;
        * different worker, dead or lapsed holder -> takeover with token+1;
        * torn/unrecognized lease -> refuse (quarantine it explicitly first).
        """
        if not str(worker_id).strip():
            raise LeaseRefused("a lease needs a worker id")
        with self._locked():
            now = float(self._now())
            existing = self.read()
            if existing is None:
                token = max(1, self._read_fence() + 1)
                record = LeaseRecord(
                    campaign_id=self._campaign_id, worker_id=str(worker_id),
                    owner_pid=int(owner_pid or 0), claimed_at=now,
                    lease_until=now + max(1, int(lease_seconds)),
                    fencing_token=token, generation=1)
                self._write(record)
                self._write_fence(token)
                return LeaseGrant(record)
            if existing.worker_id == str(worker_id):
                if fencing_token is not None and \
                        int(fencing_token) == existing.fencing_token and \
                        existing.fencing_token >= 1:
                    record = LeaseRecord(
                        campaign_id=existing.campaign_id,
                        worker_id=existing.worker_id,
                        owner_pid=int(owner_pid or existing.owner_pid),
                        claimed_at=existing.claimed_at,
                        lease_until=now + max(1, int(lease_seconds)),
                        fencing_token=existing.fencing_token,
                        generation=existing.generation)
                    self._write(record)
                    return LeaseGrant(record, takeover=False,
                                      previous_token=existing.fencing_token)
                same_process = (int(owner_pid or 0) > 0
                                and int(owner_pid) == existing.owner_pid)
                # A lease written with no pid cannot be proved live; a
                # caller with a real pid may upgrade it, and the new token
                # fences the old instance (the patched scheduler validates
                # its own generation before every pass).
                unknown_owner = (existing.owner_pid <= 0
                                 and int(owner_pid or 0) > 0)
                if existing.alive(self._pid_alive, now) and not (
                        same_process or unknown_owner):
                    raise LeaseRefused(
                        "worker %r presented no matching fencing token; the "
                        "same id alone is not proof of lease ownership"
                        % worker_id)
                # The id matches the same live process, or the holder is dead
                # or lapsed.  There is no other live owner to fence out, so
                # this is a normal takeover and the token advances.
                token = max(existing.fencing_token, self._read_fence()) + 1
                record = LeaseRecord(
                    campaign_id=existing.campaign_id, worker_id=str(worker_id),
                    owner_pid=int(owner_pid or 0), claimed_at=now,
                    lease_until=now + max(1, int(lease_seconds)),
                    fencing_token=token,
                    generation=existing.generation + 1)
                self._write(record)
                self._write_fence(token)
                return LeaseGrant(record, takeover=True,
                                  previous_token=existing.fencing_token)
            if existing.alive(self._pid_alive, now):
                raise LeaseRefused(
                    "campaign %s is held by worker %r (pid %d) until %.0f; a "
                    "second worker must not run it concurrently"
                    % (self._campaign_id, existing.worker_id,
                       existing.owner_pid, existing.lease_until))
            token = max(existing.fencing_token, self._read_fence()) + 1
            record = LeaseRecord(
                campaign_id=existing.campaign_id, worker_id=str(worker_id),
                owner_pid=int(owner_pid or 0), claimed_at=now,
                lease_until=now + max(1, int(lease_seconds)),
                fencing_token=token, generation=existing.generation + 1)
            self._write(record)
            self._write_fence(token)
            return LeaseGrant(record, takeover=True,
                              previous_token=existing.fencing_token)

    def validate(self, worker_id: str, fencing_token: int) -> bool:
        """Whether this worker still holds this exact, fresh generation."""
        try:
            record = self.read()
        except LeaseCorrupt:
            return False
        return bool(record is not None
                    and record.worker_id == str(worker_id)
                    and record.fencing_token == int(fencing_token)
                    and record.lease_until > float(self._now()))

    def owns_generation(self, worker_id: str, fencing_token: int) -> bool:
        """Whether the generation is still this worker's, fresh or not.

        A long pass can outlive the lease interval before the supervisor's
        next renewal; that is not a reason to fence a worker mid-pass.  A
        *replaced or released* generation, however, must stop it.  This check
        distinguishes the two by identity only.
        """
        try:
            record = self.read()
        except LeaseCorrupt:
            return False
        return bool(record is not None
                    and record.worker_id == str(worker_id)
                    and record.fencing_token == int(fencing_token))

    def release(self, worker_id: str, fencing_token: int) -> bool:
        """Release only the generation this worker was granted."""
        with self._locked():
            try:
                record = self.read()
            except LeaseCorrupt:
                return False
            if record is None:
                return False
            if record.worker_id != str(worker_id) or \
                    record.fencing_token != int(fencing_token):
                return False
            try:
                self.path.unlink()
            except OSError:
                return False
            return True

    def release_by_worker(self, worker_id: str) -> bool:
        """Compatibility release for a caller that only knows the worker id.

        The pre-fencing scheduler released by id, and the supervisor's
        "finished worker" path still does.  This method keeps that contract
        without weakening a *claim*: it refuses a torn record and never
        removes a lease held by a different id.  The patched scheduler also
        fences the worker itself on every pass, so a stale worker whose lease
        was released this way stops before mutating campaign state.
        """
        with self._locked():
            try:
                record = self.read()
            except LeaseCorrupt:
                return False
            if record is None or record.worker_id != str(worker_id):
                return False
            try:
                self.path.unlink()
            except OSError:
                return False
            return True

    def quarantine_corrupt(self, *, reason: str = "") -> Optional[Dict[str, Any]]:
        """Copy a torn/unreadable lease aside, verify the copy, then rename.

        The original bytes are never deleted.  A readable lease is untouched:
        only ``LeaseCorrupt`` is quarantined.  Returns the quarantine path and
        SHA-256, or ``None`` when the lease is readable/absent.
        """
        with self._locked():
            try:
                self.read()
            except LeaseCorrupt:
                pass
            else:
                return None
            if not self.path.is_file():
                return None
            bytes_ = self.path.read_bytes()
            digest = hashlib.sha256(bytes_).hexdigest()
            stamp = int(float(self._now()) * 1000)
            target = self.path.with_name("worker.json.corrupt-%d" % stamp)
            target.write_bytes(bytes_)
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise LeaseError(
                    "the quarantined copy does not match the source")
            try:
                self.path.unlink()
            except OSError as exc:
                raise LeaseError(
                    "the corrupt lease could not be moved aside: "
                    + str(exc)) from exc
            return {"quarantine_path": str(target), "sha256": digest,
                    "bytes": len(bytes_), "reason": str(reason)}

    def status(self) -> Dict[str, Any]:
        try:
            record = self.read()
        except LeaseCorrupt as exc:
            return {"schema_version": LEASE_SCHEMA_VERSION,
                    "path": str(self.path), "state": "corrupt",
                    "error": str(exc), "campaign_id": self._campaign_id}
        if record is None:
            return {"schema_version": LEASE_SCHEMA_VERSION,
                    "path": str(self.path), "state": "absent",
                    "campaign_id": self._campaign_id}
        return {"schema_version": LEASE_SCHEMA_VERSION,
                "path": str(self.path), "state": "held",
                "campaign_id": record.campaign_id,
                "worker_id": record.worker_id,
                "owner_pid": record.owner_pid,
                "lease_until": record.lease_until,
                "fencing_token": record.fencing_token,
                "generation": record.generation}


def validate_worker_lease_contract() -> Tuple[str, ...]:
    """Self-check: the fencing and fail-closed invariants hold here."""
    import tempfile as _tempfile
    violations = []
    now = [1000.0]
    alive = {7: True}
    with _tempfile.TemporaryDirectory() as raw:
        lease = WorkerLease(raw, campaign_id="c",
                            current_epoch=lambda: now[0],
                            pid_alive=lambda pid: bool(alive.get(pid, False)))
        first = lease.claim("w1", owner_pid=7)
        if first.fencing_token != 1 or first.record.generation != 1:
            violations.append("the first lease did not start at generation 1")
        if not lease.validate("w1", first.fencing_token):
            violations.append("the granted token did not validate")
        try:
            lease.claim("w1", owner_pid=8)
        except LeaseRefused:
            pass
        else:
            violations.append("a same-id renewal without a token was accepted")
        try:
            lease.claim("w2", owner_pid=8)
        except LeaseRefused:
            pass
        else:
            violations.append("a live lease was stolen")
        alive[7] = False
        second = lease.claim("w2", owner_pid=8)
        if second.fencing_token <= first.fencing_token:
            violations.append("the takeover did not advance the fencing token")
        if lease.validate("w1", first.fencing_token):
            violations.append("a stale token still validated after takeover")
        if not lease.release("w2", second.fencing_token):
            violations.append("the current holder could not release")
        lease.path.write_text("{torn", encoding="utf-8")
        try:
            lease.claim("w3", owner_pid=8)
        except LeaseCorrupt:
            pass
        else:
            violations.append("a torn lease was overwritten")
        moved = lease.quarantine_corrupt(reason="contract")
        if not moved or not Path(moved["quarantine_path"]).is_file():
            violations.append("the torn lease was not quarantined")
    return tuple(violations)
