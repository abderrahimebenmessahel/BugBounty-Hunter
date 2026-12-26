"""Non-destructive state hygiene for long campaigns.

The live journals grew because a campaign that had nothing to do kept writing
that it had nothing to do: one campaign reached 370,078 records / 221 MB, of
which 140,061 were ``iteration``, 136,701 ``resumable_park_pending`` and
47,940 ``rate_limited_approved`` -- against 299 completed actions.  Reports
and state files grew the same way (a 57 MB report of full edge arrays).

This module does not delete, rewrite or truncate any of it.  The journal is
the audit trail and a hash-chained record; losing a row to make a file smaller
would be exactly the kind of "cleanup" the project forbids.  Instead it adds
four operations that every reader can use:

* :class:`JournalProjection` -- a byte-cursor, page-at-a-time reader over a
  JSONL journal.  A 40-row operator view costs O(page), not O(file), and the
  totals are a separate one-pass counter that retains only event-type keys.
* :func:`compress_spin_events` -- a *projection* that collapses consecutive
  no-progress events into one counted summary.  It returns new records; the
  source file is untouched.
* :class:`NoProgressDetector` -- an O(1)-memory breaker that recognises a run
  of passes with identical durable state (same evidence count, same budget,
  same status) and recommends a stop instead of another spin.  It never acts.
* :func:`route_template` / :func:`dedupe_by_fingerprint` -- semantic identity
  for records that differ only by identifiers or query order, so an operator
  view can show one row per route/hypothesis rather than one per pass.

WHAT THIS MODULE NEVER DOES.

It never modifies a journal or a state file, never removes an evidence record,
never hides an unresolved blocker, and never treats a route template as an
authorization decision.  A template is an identity for deduplication only;
every authorization check remains exact-string and lives elsewhere.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "SPIN_EVENT_TYPES", "DedupeResult", "IncrementalFingerprintIndex",
    "JournalProjection", "NoProgressDetector", "NoProgressVerdict",
    "ProgressSnapshot", "ProjectionPage", "compress_spin_events",
    "count_projected_records", "dedupe_by_fingerprint", "route_template",
    "route_fingerprint", "semantic_event_key", "validate_state_hygiene_contract",
]

STATE_HYGIENE_SCHEMA_VERSION = "bbh-state-hygiene-v1"

#: Events that record a pass with no new evidence and no new request.  They
#: are real journal rows (kept on disk); only an operator projection collapses
#: them.  ``action_selected`` is deliberately absent: it names work.
SPIN_EVENT_TYPES = frozenset({
    "iteration",
    "resumable_park_pending",
    "rate_limited_approved",
    "rate_limited",
    # Campaign-journal spellings of the same waiting states.  Waiting for an
    # authorization or a rate window is a state, not progress; when it repeats
    # unchanged it is exactly the spin this projection collapses.
    "execution_awaiting_authorization",
    "rate_window_deferral",
    "independent_work_continues",
})

#: The marker a compressed projection uses for a run of spin events.
SPIN_SUMMARY = "spin_summary"


def event_type_of(payload: Mapping[str, Any]) -> str:
    """The event's own type, across the project's two journal schemas.

    An orchestration event carries a top-level ``event_type``.  A campaign
    journal record wraps its payload under ``event`` and names the type
    ``event.event``.  A record whose type cannot be established is returned as
    an empty string and is always treated as substantive -- an unknown type is
    never a licence to collapse it.
    """
    record = dict(payload or {})
    event_type = record.get("event_type")
    if isinstance(event_type, str) and event_type:
        return event_type
    nested = record.get("event")
    if isinstance(nested, Mapping):
        inner = nested.get("event")
        if isinstance(inner, str):
            return inner
    if isinstance(nested, str) and nested in SPIN_EVENT_TYPES:
        return nested
    return ""


def event_ordinal_of(payload: Mapping[str, Any]) -> int:
    """A monotone-enough ordinal for a projection summary."""
    record = dict(payload or {})
    for key in ("timestamp_epoch", "sequence"):
        value = record.get(key)
        if isinstance(value, (int, float)):
            return int(value)
    nested = record.get("event")
    if isinstance(nested, Mapping):
        for key in ("index", "epoch"):
            value = nested.get(key)
            if isinstance(value, (int, float)):
                return int(value)
    return 0


# ---------------------------------------------------------------------------
# Semantic identity
# ---------------------------------------------------------------------------


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{32}|"
                     r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_INT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,18})$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,}$")


def _template_segment(segment: str) -> str:
    if not segment:
        return segment
    if _INT_RE.match(segment):
        return "{int}"
    if _UUID_RE.match(segment):
        return "{uuid}"
    if _HEX_RE.match(segment):
        return "{hex}"
    # A long mixed alphanumeric segment is usually an object or session id.
    # Only substitute when it carries both letters and digits, so a real word
    # (``settings``) stays readable.
    if _TOKEN_RE.match(segment) and any(c.isdigit() for c in segment) \
            and any(c.isalpha() for c in segment):
        return "{token}"
    return segment


def route_template(url: str) -> str:
    """A stable route identity for deduplication -- never for authorization.

    ``/api/users/123/orders/<uuid>?b=2&a=1`` becomes
    ``/api/users/{int}/orders/{uuid}?a={value}&b={value}``.  The host is
    lowercased and the default port removed so two spellings of the same
    origin compare equal.  The fragment is dropped: it is never sent.

    This is an identity for an operator view or a hypothesis key.  It must
    not be compared to an authorization envelope, whose targets are exact
    strings by design.
    """
    value = str(url or "").strip()
    if not value:
        return ""
    from urllib.parse import urlsplit, urlunsplit
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port and not ((scheme == "http" and port == 80)
                     or (scheme == "https" and port == 443)):
        host = "%s:%d" % (host, port)
    path = "/".join(_template_segment(segment)
                    for segment in (parts.path or "/").split("/"))
    if not path.startswith("/"):
        path = "/" + path
    query_keys = []
    if parts.query:
        for pair in parts.query.split("&"):
            key = pair.split("=", 1)[0]
            if key:
                query_keys.append(key)
    query = "&".join("%s={value}" % key for key in sorted(query_keys))
    return urlunsplit((scheme, host, path, query, ""))


def route_fingerprint(url: str) -> str:
    """The digest of :func:`route_template` for one URL."""
    return "route-" + hashlib.sha256(
        route_template(url).encode("utf-8")).hexdigest()[:16]


def semantic_event_key(event: Mapping[str, Any]) -> str:
    """An identity for a journal row in an operator projection.

    A substantive event keeps its own ``event_id``: two different
    observations are never merged.  A spin event is identified by its type and
    campaign, so a projection can collapse the run while the file keeps every
    row and its hash chain.
    """
    payload = dict(event or {})
    event_type = event_type_of(payload)
    if event_type in SPIN_EVENT_TYPES:
        return "spin:%s:%s" % (payload.get("campaign_id", ""), event_type)
    if payload.get("event_id"):
        return "event:" + str(payload["event_id"])
    if payload.get("digest"):
        return "digest:" + str(payload["digest"])
    # An unidentifiable substantive row is never deduplicated: an identity
    # the caller could not establish is not a licence to merge evidence.
    return ""


@dataclass(frozen=True)
class DedupeResult:
    """The result of a non-destructive deduplication."""

    unique: Tuple[Any, ...]
    duplicate_count: int
    duplicate_indices: Tuple[int, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"unique": len(self.unique),
                "duplicate_count": self.duplicate_count,
                "duplicate_indices": list(self.duplicate_indices)}


def dedupe_by_fingerprint(
        records: Iterable[Any],
        fingerprint: Callable[[Any], str],
        *,
        protected: Optional[Callable[[Any], bool]] = None) -> DedupeResult:
    """Keep the first record per fingerprint; count, never drop, the rest.

    A record with an empty fingerprint, or one for which ``protected`` returns
    true, is always kept: an identity the caller could not establish is not a
    licence to merge evidence.  The source sequence is not modified.
    """
    seen: Dict[str, int] = {}
    unique: List[Any] = []
    duplicates: List[int] = []
    for index, record in enumerate(records):
        key = str(fingerprint(record) or "")
        if not key or (protected is not None and protected(record)):
            unique.append(record)
            continue
        if key in seen:
            duplicates.append(index)
            continue
        seen[key] = index
        unique.append(record)
    return DedupeResult(tuple(unique), len(duplicates), tuple(duplicates))


# ---------------------------------------------------------------------------
# Journal projection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProjectionPage:
    """One bounded page of a journal projection."""

    rows: Tuple[Dict[str, Any], ...]
    offset: int
    next_offset: int
    reset: bool = False
    skipped_spin: int = 0
    malformed: int = 0
    has_more: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"rows": [dict(row) for row in self.rows],
                "offset": self.offset, "next_offset": self.next_offset,
                "reset": self.reset, "skipped_spin": self.skipped_spin,
                "malformed": self.malformed, "has_more": self.has_more}


class JournalProjection:
    """Page-at-a-time reading of a JSONL journal without loading the file.

    ``page`` seeks to a byte offset and reads only until it has ``limit``
    visible rows.  ``totals`` is a single streaming pass that keeps only a
    per-event-type counter, so it is O(distinct types), not O(records).  The
    file is opened read-only and is never rewritten.
    """

    def __init__(self, path: str | Path,
                 spin_types: Optional[Iterable[str]] = None) -> None:
        self._path = Path(path)
        self._spin = frozenset(spin_types or SPIN_EVENT_TYPES)

    @property
    def path(self) -> Path:
        return self._path

    def page(self, *, offset: int = 0, limit: int = 100,
             include_spin: bool = False,
             event_types: Optional[Iterable[str]] = None) -> ProjectionPage:
        size = self._path.stat().st_size if self._path.is_file() else 0
        requested = max(0, int(offset or 0))
        reset = requested > size
        if reset:
            requested = 0
        allowed = frozenset(str(t) for t in event_types) if event_types else None
        rows: List[Dict[str, Any]] = []
        skipped = 0
        malformed = 0
        next_offset = requested
        if not self._path.is_file():
            return ProjectionPage((), requested, requested, reset, 0, 0, False)
        bound = max(1, int(limit or 1))
        with open(self._path, "rb") as handle:
            handle.seek(requested)
            while len(rows) < bound:
                raw = handle.readline()
                if not raw:
                    break
                next_offset = handle.tell()
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    payload = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    malformed += 1
                    continue
                if not isinstance(payload, dict):
                    malformed += 1
                    continue
                event_type = event_type_of(payload)
                if allowed is not None and event_type not in allowed:
                    if event_type in self._spin:
                        skipped += 1
                    continue
                if not include_spin and event_type in self._spin:
                    skipped += 1
                    continue
                rows.append(payload)
            has_more = handle.read(1) != b""
        return ProjectionPage(tuple(rows), requested, next_offset, reset,
                              skipped, malformed, has_more)

    def totals(self) -> Dict[str, Any]:
        """Counts by event type and the file's size, in one streaming pass."""
        counts: Counter = Counter()
        records = 0
        malformed = 0
        if not self._path.is_file():
            return {"schema_version": STATE_HYGIENE_SCHEMA_VERSION,
                    "path": str(self._path), "bytes": 0, "records": 0,
                    "by_event_type": {}, "spin_records": 0,
                    "substantive_records": 0, "malformed": 0}
        with open(self._path, "rb") as handle:
            for raw in handle:
                stripped = raw.strip()
                if not stripped:
                    continue
                records += 1
                try:
                    payload = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    malformed += 1
                    continue
                event_type = event_type_of(payload) \
                    if isinstance(payload, dict) else ""
                counts[event_type or "<none>"] += 1
        spin = sum(count for event_type, count in counts.items()
                   if event_type in self._spin)
        return {
            "schema_version": STATE_HYGIENE_SCHEMA_VERSION,
            "path": str(self._path),
            "bytes": self._path.stat().st_size,
            "records": records,
            "by_event_type": dict(sorted(counts.items())),
            "spin_records": spin,
            "substantive_records": records - spin,
            "malformed": malformed,
        }


def compress_spin_events(events: Iterable[Mapping[str, Any]],
                         spin_types: Optional[Iterable[str]] = None
                         ) -> Tuple[Dict[str, Any], ...]:
    """Collapse consecutive spin events into one counted summary (projection).

    Substantive events pass through unchanged, in order.  A *block* of spin
    events -- any number of consecutive no-progress rows, of any spin types --
    becomes a single ``spin_summary`` row carrying the block's per-type
    counts, total count, first and last epoch, and no payloads.  Collapsing
    the block (rather than each same-type run) is what makes an interleaved
    wait -- ``iteration`` next to ``rate_limited_approved`` next to
    ``resumable_park_pending`` -- one row instead of thousands.  The original
    records are untouched and remain the audit authority.
    """
    spin = frozenset(spin_types or SPIN_EVENT_TYPES)
    out: List[Dict[str, Any]] = []
    run: Optional[Dict[str, Any]] = None

    def _flush() -> None:
        nonlocal run
        if run is not None:
            out.append(run)
            run = None

    for event in events:
        payload = dict(event or {})
        event_type = event_type_of(payload)
        if event_type not in spin:
            _flush()
            out.append(payload)
            continue
        epoch = event_ordinal_of(payload)
        if run is not None:
            run["count"] += 1
            run["counts_by_type"][event_type] = \
                run["counts_by_type"].get(event_type, 0) + 1
            run["last_epoch"] = max(int(run["last_epoch"]), epoch)
            continue
        run = {"event_type": SPIN_SUMMARY,
               "counts_by_type": {event_type: 1},
               "count": 1, "first_epoch": epoch, "last_epoch": epoch}
    _flush()
    return tuple(out)


def count_projected_records(path: str | Path,
                            spin_types: Optional[Iterable[str]] = None
                            ) -> Dict[str, Any]:
    """Count the projection's rows for a whole journal, in O(1) memory.

    This is the measurement an operator needs before deciding whether a view
    is unusable: how many rows would remain after collapsing each consecutive
    spin run to one summary.  It streams the file and retains only the current
    run, so it scales to a journal of any size and never loads the log.
    """
    spin = frozenset(spin_types or SPIN_EVENT_TYPES)
    source = Path(path)
    records = 0
    malformed = 0
    spin_records = 0
    substantive = 0
    projected = 0
    spin_runs = 0
    current_spin = ""
    if not source.is_file():
        return {"records": 0, "projected_records": 0, "spin_records": 0,
                "spin_runs": 0, "substantive_records": 0, "malformed": 0}
    with open(source, "rb") as handle:
        for raw in handle:
            stripped = raw.strip()
            if not stripped:
                continue
            records += 1
            try:
                payload = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                malformed += 1
                projected += 1
                current_spin = ""
                continue
            event_type = event_type_of(payload) if isinstance(payload, dict) \
                else ""
            if event_type in spin:
                spin_records += 1
                if not current_spin:
                    spin_runs += 1
                    projected += 1
                    current_spin = event_type
                continue
            substantive += 1
            projected += 1
            current_spin = ""
    return {"records": records, "projected_records": projected,
            "spin_records": spin_records, "spin_runs": spin_runs,
            "substantive_records": substantive, "malformed": malformed,
            "row_reduction": (round(1 - projected / float(records), 4)
                              if records else 0.0)}


# ---------------------------------------------------------------------------
# No-progress breaker
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProgressSnapshot:
    """What a pass actually changed, independent of the iteration counter."""

    iteration: int = 0
    status: str = ""
    coverage_digest: str = ""
    evidence_count: int = 0
    pending_inputs: int = 0
    pending_approvals: int = 0
    pending_approvals_digest: str = ""
    requests_spent: int = 0
    plan_digest: str = ""

    def progress_key(self) -> str:
        material = {
            "status": self.status,
            "coverage_digest": self.coverage_digest,
            "evidence_count": int(self.evidence_count),
            "pending_inputs": int(self.pending_inputs),
            "pending_approvals": int(self.pending_approvals),
            "pending_approvals_digest": self.pending_approvals_digest,
            "requests_spent": int(self.requests_spent),
            "plan_digest": self.plan_digest,
        }
        return hashlib.sha256(json.dumps(
            material, sort_keys=True).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class NoProgressVerdict:
    """The breaker's read-only recommendation."""

    stuck: bool
    identical_passes: int
    first_iteration: int = 0
    last_iteration: int = 0
    reason: str = ""
    recommended_action: str = "continue"

    def to_dict(self) -> Dict[str, Any]:
        return {"stuck": self.stuck,
                "identical_passes": self.identical_passes,
                "first_iteration": self.first_iteration,
                "last_iteration": self.last_iteration,
                "reason": self.reason,
                "recommended_action": self.recommended_action,
                "authorization_implied": False}


class NoProgressDetector:
    """Detect a run of passes that changed nothing durable.

    The detector keeps O(window) snapshots for operator diagnostics and one
    current key.  It never stops anything itself: a caller may use the
    verdict to park the campaign and ask the operator, but the scheduler's
    own stop is the only thing that stops work.
    """

    def __init__(self, *, max_identical: int = 12, window: int = 64) -> None:
        if max_identical < 2:
            raise ValueError("max_identical must be at least 2")
        self._max_identical = int(max_identical)
        self._window = max(1, int(window))
        self._history: Deque[Tuple[int, str]] = deque(maxlen=self._window)
        self._key = ""
        self._identical = 0
        self._first = 0

    def observe(self, snapshot: ProgressSnapshot) -> NoProgressVerdict:
        key = snapshot.progress_key()
        if key == self._key:
            self._identical += 1
        else:
            self._key = key
            self._identical = 1
            self._first = int(snapshot.iteration)
        self._history.append((int(snapshot.iteration), key))
        stuck = self._identical >= self._max_identical
        return NoProgressVerdict(
            stuck=stuck,
            identical_passes=self._identical,
            first_iteration=self._first,
            last_iteration=int(snapshot.iteration),
            reason=("the durable state has not changed across %d consecutive "
                    "passes: no new evidence, no new request, no budget, "
                    "status or plan change" % self._identical) if stuck else "",
            recommended_action="stop_spin" if stuck else "continue")

    def reset(self) -> None:
        self._key = ""
        self._identical = 0
        self._first = 0
        self._history.clear()

    @property
    def history(self) -> Tuple[Tuple[int, str], ...]:
        return tuple(self._history)


# ---------------------------------------------------------------------------
# Incremental correlation anchors
# ---------------------------------------------------------------------------


class IncrementalFingerprintIndex:
    """A durable, bounded set of already-processed evidence fingerprints.

    Correlation passes recompute over every retained record each time.  This
    index lets a caller derive only for *new* anchors.  It stores fingerprints
    and nothing else -- no statements, targets or evidence bodies -- and a
    fingerprint that falls out of the bounded set is simply processed again,
    which is safe because every derivation is idempotent.
    """

    def __init__(self, path: str | Path, *, capacity: int = 50000) -> None:
        self._path = Path(path)
        self._capacity = max(1, int(capacity))
        self._order: List[str] = []
        self._seen: Dict[str, None] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.is_file():
            return
        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(payload, dict) or \
                payload.get("schema_version") != STATE_HYGIENE_SCHEMA_VERSION:
            return
        for value in payload.get("fingerprints", ()):
            text = str(value)
            if text and text not in self._seen:
                self._seen[text] = None
                self._order.append(text)

    def new_fingerprints(self, fingerprints: Iterable[str]) -> Tuple[str, ...]:
        fresh: List[str] = []
        for value in fingerprints:
            text = str(value or "")
            if text and text not in self._seen and text not in fresh:
                fresh.append(text)
        return tuple(fresh)

    def commit(self, fingerprints: Iterable[str]) -> None:
        changed = False
        for value in fingerprints:
            text = str(value or "")
            if not text or text in self._seen:
                continue
            self._seen[text] = None
            self._order.append(text)
            changed = True
        if not changed:
            return
        overflow = len(self._order) - self._capacity
        if overflow > 0:
            for text in self._order[:overflow]:
                self._seen.pop(text, None)
            self._order = self._order[overflow:]
        self._write()

    def _write(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"schema_version": STATE_HYGIENE_SCHEMA_VERSION,
             "fingerprints": self._order}, sort_keys=True).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(self._path.parent),
                                            prefix=".anchors-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, self._path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def __len__(self) -> int:
        return len(self._order)

    def status(self) -> Dict[str, Any]:
        return {"schema_version": STATE_HYGIENE_SCHEMA_VERSION,
                "path": str(self._path),
                "fingerprints": len(self._order),
                "capacity": self._capacity,
                "authorization_implied": False}


def validate_state_hygiene_contract() -> Tuple[str, ...]:
    """Self-check: the projection and breaker invariants hold here."""
    violations: List[str] = []
    if route_template("https://EXAMPLE.com:443/a/1?b=2&a=1#frag") != \
            "https://example.com/a/{int}?a={value}&b={value}":
        violations.append("route template did not normalize as documented")
    if route_template("https://example.com/Api/Users") != \
            "https://example.com/Api/Users":
        violations.append("route template changed a meaningful path")
    spin = [{"event_type": "iteration", "timestamp_epoch": i}
            for i in range(10)]
    compressed = compress_spin_events(spin)
    if len(compressed) != 1 or compressed[0]["count"] != 10:
        violations.append("a spin run did not collapse to one summary")
    detector = NoProgressDetector(max_identical=3)
    snapshot = ProgressSnapshot(iteration=1, status="running",
                                evidence_count=1, requests_spent=1)
    verdict = None
    for index in range(1, 5):
        verdict = detector.observe(
            ProgressSnapshot(iteration=index, status="running",
                             evidence_count=1, requests_spent=1))
    if verdict is None or not verdict.stuck:
        violations.append("the no-progress breaker did not trip")
    changed = detector.observe(
        ProgressSnapshot(iteration=5, status="running",
                         evidence_count=2, requests_spent=2))
    if changed.stuck:
        violations.append("the no-progress breaker did not reset on progress")
    return tuple(violations)
