"""The durable append-only event timeline for one campaign.

The scheduler's in-state ``events`` tuple is a RECENT WINDOW, not the audit
trail.  That distinction was never made real: the autonomous campaign family
had no timeline at all, so every event existed only inside ``state.json``
-- and ``state.json`` is rewritten whole on every iteration.  A campaign that
spins therefore writes its spin into a file that only grows, and nothing else
on disk records what happened.

The live proof: ``data/autonomous_campaigns/camp-comprehensive-e02551cca4b5``
reached **108.9 MB** after 44,158 iterations, of which ``events`` alone was
56.8 MB across 132,933 entries -- 44,110 ``iteration``, 42,152
``rate_limited_approved`` and 41,763 ``resumable_park_pending`` records of a
campaign that issued no request and produced no finding.  The 4,897
``events.jsonl`` journals in this repository all belong to a DIFFERENT campaign
family (the single-target research campaigns under ``data/campaign_*``); this
family had none, so trimming ``state.events`` there would have destroyed the
only record of those events.  This module is that record.

Design constraints, in order:

1. **O(1) append.**  ``CampaignLedger.append`` replays the whole chain before
   writing, which is O(n) per append and O(n^2) over a campaign -- a new defect
   at this volume.  This journal reads only the TAIL to learn the previous
   digest, then appends and fsyncs.  Chain verification is an explicit,
   separate, whole-file operation (``verify``), never part of the write path.
2. **Tamper-evident, not tamper-foolproof.**  Each line chains to the previous
   line's digest, so a modification, deletion or insertion in the middle breaks
   the chain from that point on and ``verify`` reports it.  The chain cannot
   prove the events were true, only that the file was not edited after the
   fact.
3. **Nothing is inferred from the journal.**  It is an append-only record of
   what the scheduler decided; it authorizes nothing, asserts nothing, and is
   never a substitute for a retained observation.

A writer failure is the CALLER's decision.  The scheduler treats it as a
recording degradation: it keeps the unbounded event list rather than drop
events that would otherwise exist nowhere.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

SCHEMA_VERSION = "campaign-event-journal-v1"
#: Enough to hold one full record line even for the largest event detail.
TAIL_READ_BYTES = 262144
#: A campaign id becomes a path segment; refuse anything that escapes it.
MAX_ID_BYTES = 128


class JournalError(RuntimeError):
    """The journal could not be written or could not be verified."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise JournalError(message)


class CampaignJournal:
    """One append-only, hash-chained timeline for one campaign id.

    The file is ``<root>/campaign_manager/<campaign_id>/events.jsonl`` -- the
    same layout the existing readers glob
    (``(root / "campaign_manager").glob("*/events.jsonl")``), so a journal
    written here is visible to them and to any future reader without a new
    convention.
    """

    def __init__(self, root: str | Path, campaign_id: str) -> None:
        if not campaign_id or not isinstance(campaign_id, str):
            raise JournalError("campaign id required")
        if len(campaign_id.encode("utf-8")) > MAX_ID_BYTES:
            raise JournalError("campaign id exceeds limit")
        from agent.campaign_identity import validate_campaign_id
        try:
            validate_campaign_id(campaign_id)
        except ValueError as exc:
            raise JournalError("malformed campaign id") from exc
        self._root = Path(root)
        self._campaign_id = campaign_id
        #: The tail this instance last wrote or read, so a batch of appends
        #: reads the file once instead of once per append.
        self._cached_tail: Optional[Tuple[int, str]] = None

    @property
    def path(self) -> Path:
        from agent.campaign_identity import campaign_child_path
        return campaign_child_path(
            self._root / "campaign_manager", self._campaign_id,
            "events.jsonl")

    @property
    def campaign_id(self) -> str:
        return self._campaign_id

    # -- reading ------------------------------------------------------------ #

    def _tail(self) -> Tuple[int, str]:
        """(sequence, digest) of the last record, without reading the file.

        Seeks to the end and reads a bounded tail, so this stays O(1) in the
        file's length for ONE read.  Reading the file on every append is not
        O(1) in any useful sense: backfilling a 142,509-event journal this way
        read 256 KB per append -- about 36 GB of I/O and a seven-minute
        campaign load.  So the tail a successful append produced is cached
        on the instance, and a batch of appends reads the file exactly once.

        The cache is per-instance and is only ever extended by a successful
        append of THIS instance, so two writers on the same file each pay
        their own tail read and the chain breaks loudly on a genuine conflict
        rather than silently continuing a stale digest.

        An absent or unreadable journal has no tail, which is the genesis
        case, not an error.
        """
        if self._cached_tail is not None:
            return self._cached_tail
        path = self.path
        try:
            size = path.stat().st_size
        except OSError:
            return 0, ""
        if size <= 0:
            return 0, ""
        with path.open("rb") as handle:
            handle.seek(max(0, size - TAIL_READ_BYTES))
            chunk = handle.read()
        lines = [ln for ln in chunk.decode("utf-8", "replace").splitlines()
                 if ln.strip()]
        if not lines:
            return 0, ""
        try:
            record = json.loads(lines[-1])
        except ValueError:
            raise JournalError("journal tail is unreadable") from None
        if not isinstance(record, dict):
            raise JournalError("journal tail is not a record")
        tail = (int(record.get("sequence", 0) or 0),
                str(record.get("digest", "")))
        self._cached_tail = tail
        return tail

    def tail(self) -> Tuple[int, str]:
        """The last record's sequence and digest.  Cached per instance."""
        return self._tail()

    def count(self) -> int:
        """The number of records, from the tail (no replay)."""
        sequence, _ = self._tail()
        return sequence

    def replay(self) -> Tuple[Dict[str, Any], ...]:
        """Every record in chain order.  Used by verification and reports."""
        path = self.path
        if not path.is_file():
            return ()
        records: List[Dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except ValueError as exc:
                    raise JournalError(
                        "unreadable journal line %d" % line_number) from exc
                if not isinstance(payload, dict):
                    raise JournalError(
                        "journal line %d is not a record" % line_number)
                records.append(payload)
        return tuple(records)

    # -- writing ------------------------------------------------------------ #

    @staticmethod
    def _chained(event: Mapping[str, Any], sequence: int, prev_digest: str,
                 campaign_id: str) -> Tuple[Dict[str, Any], bytes]:
        """One record and its serialized line, chained to ``prev_digest``."""
        record = {
            "schema_version": SCHEMA_VERSION,
            "campaign_id": campaign_id,
            "sequence": sequence,
            "prev_digest": prev_digest,
            "event": dict(event),
            "digest": "",
        }
        record["digest"] = _sha(_canonical({
            "campaign_id": record["campaign_id"],
            "sequence": record["sequence"],
            "prev_digest": record["prev_digest"],
            "event": record["event"],
        }))
        return record, json.dumps(record, sort_keys=True,
                                  separators=(",", ":")).encode("utf-8")

    def _write(self, payload: bytes) -> None:
        """Append the given record line(s) and fsync once.

        O_APPEND over the whole batch keeps the write atomic with respect to
        other appenders, so two workers racing on the same campaign cannot
        interleave; the chain then fails verification, which is the correct
        loud outcome.

        The third ``os.open`` argument is the CREATION MODE, not a flag:
        passing a flag there created the file with mode 0 on Windows, so every
        append after the first was refused with EACCES -- and the scheduler's
        fail-open path swallowed it as a recording degradation.
        """
        path = self.path
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path),
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)

    def append(self, event: Mapping[str, Any]) -> Dict[str, Any]:
        """Append one event and fsync.  Returns the record written.

        The chain is NOT replayed: only the tail digest is read (cached per
        instance).  A gap can therefore only be produced by a partial line,
        which ``verify`` detects -- a truncated final line makes the file fail
        verification rather than silently opening a new, valid-looking tail.

        One fsync per event is the durability guarantee for the LIVE path: a
        campaign that loses its last recorded iteration still has everything
        before it.  Use :meth:`append_many` for a bulk migration, where the
        same guarantee is delivered once for the whole batch.
        """
        if not isinstance(event, Mapping):
            raise JournalError("event must be a mapping")
        sequence, prev_digest = self._tail()
        record, line = self._chained(event, sequence + 1, prev_digest,
                                     self._campaign_id)
        self._write(line + b"\n")
        # The tail this instance now owns, cached so the next append in the
        # same process does not re-read the file.
        self._cached_tail = (int(record["sequence"]), str(record["digest"]))
        return record

    def append_many(self, events: Sequence[Mapping[str, Any]]) -> int:
        """Append many events in ONE fsynced write; return how many landed.

        For bulk migration -- a pre-journal state file carrying 100k+ events
        -- where a per-event fsync turns a one-time recovery into minutes of
        I/O.  The durability property is unchanged in kind: the whole batch
        reaches the disk together, or a partial write leaves a truncated
        trailing line and ``verify`` reports it, which keeps the campaign from
        trimming history it cannot prove it saved.
        """
        items = list(events)
        for item in items:
            if not isinstance(item, Mapping):
                raise JournalError("every event must be a mapping")
        if not items:
            return 0
        sequence, prev_digest = self._tail()
        chunks: List[bytes] = []
        last = (sequence, prev_digest)
        for item in items:
            sequence = sequence + 1
            record, line = self._chained(item, sequence, prev_digest,
                                         self._campaign_id)
            prev_digest = str(record["digest"])
            last = (sequence, prev_digest)
            chunks.append(line + b"\n")
        self._write(b"".join(chunks))
        self._cached_tail = last
        return len(items)

    # -- verification ------------------------------------------------------- #

    def verify(self) -> Tuple[int, Optional[str]]:
        """(records, first problem).  None problem means the chain is intact.

        Rewalks the whole file, recomputing every digest and every link.  This
        is deliberately NOT on the write path: it is the audit operation a
        report or a recovery runs on purpose.
        """
        records = self.replay()
        expected_prev = ""
        expected_sequence = 0
        for record in records:
            expected_sequence += 1
            if record.get("schema_version") != SCHEMA_VERSION:
                return len(records), "journal schema mismatch"
            if str(record.get("campaign_id", "")) != self._campaign_id:
                return len(records), "journal campaign identity mismatch"
            if record.get("sequence") != expected_sequence:
                return len(records), (
                    "journal sequence %s is not contiguous at record %d"
                    % (record.get("sequence"), expected_sequence))
            if record.get("prev_digest") != expected_prev:
                return len(records), (
                    "journal chain breaks at sequence %s" % expected_sequence)
            recomputed = _sha(_canonical({
                "campaign_id": record.get("campaign_id"),
                "sequence": record.get("sequence"),
                "prev_digest": record.get("prev_digest"),
                "event": record.get("event"),
            }))
            if recomputed != record.get("digest"):
                return len(records), (
                    "journal record %s was modified after the fact"
                    % expected_sequence)
            expected_prev = str(record.get("digest", ""))
        return len(records), None
