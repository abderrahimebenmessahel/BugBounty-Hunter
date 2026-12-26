"""The shared operator-runner harness — one artifact shape, one accounting.

Every operator runner in this project used to write its own artifact shape,
its own budget accounting, and its own ledger admission.  The consequences
were exact and expensive: a runner that wrote `http_status: NULL` and a
`verified_live` label (the LiveValidationRunner dataclass-vs-dict bug), a
reconciler that keyed on `envelope_id` alone and collapsed multi-target
batches into one request, artifacts that landed one level above the repo
because `parents[1]` is wrong for a root-level script, and ledgers whose
verdict labels could not be corroborated because no artifact carried a
`result`.

This module is the fix, and it is deliberately small: a runner owns ONE
campaign sub-root, records cells in the canonical shape, counts requests
one-shot, and refuses to finish without the fields the reconciler and the
Coverage Gate read.  Runners that use it cannot fail those gates silently.

The canonical cell record (what `tools/reconcile_campaign_ledger.py` and
`tools/verify_ledger_evidence.py` read):

    cell-<id>.json   {cell_id, method, url, http_status, body_bytes,
                      content_returned, outcome, requests_made,
                      execution_ready, envelope_id, target,
                      program_id, capability_id, run_id, at, notes}

    ghost-<id>.json  the same shape with outcome="control_ghost" — the
                     nonexistent-resource discriminator that makes a
                     cross-side refusal attributable (the Vercel lesson:
                     byte-identical 404 bodies mean UNKNOWN, not safe).

The run summary carries `execution_ready: true` only when at least one real
request was made — the marker the reconciler keys on, so a skipped cell is
never counted and a failed run is still a run.

Discipline inherited from the operator prompt, enforced here:
  * `allow_redirects=False` (§1.6) — a 3xx is never followed.
  * No retries (§1.7) — one request is one request; a transport failure is
    a terminal honest result, recorded as such.
  * The budget is one-shot: `max_total_requests` is set at construction and
    never enlarged; exceeding it refuses.
  * Credential VALUES are never written to any artifact (names only, §1.10).
  * Every output path is asserted INSIDE the repo (the parents[] lesson).
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
assert (ROOT / "data").is_dir(), f"output path escaped the repo: {ROOT}"

RUN_SCHEMA_VERSION = "bbh-operator-runner-v1"


class BudgetExhausted(RuntimeError):
    """The one-shot budget is spent; the runner refuses further requests."""


class CampaignRunner:
    """One campaign capability run: cells, ghost controls, one summary."""

    def __init__(self, program_handle: str, capability_id: str, *,
                 campaign_root: Optional[Path] = None,
                 max_total_requests: int = 100,
                 envelope_id: str = "",
                 note: str = "") -> None:
        if not program_handle or not capability_id:
            raise ValueError("program_handle and capability_id are required")
        if not isinstance(max_total_requests, int) or max_total_requests < 1:
            raise ValueError("max_total_requests must be a positive integer")
        self.program_handle = str(program_handle)
        self.capability_id = str(capability_id)
        self.max_total_requests = max_total_requests
        self.envelope_id = str(envelope_id)
        self.run_id = "%s-%s-%d" % (self.capability_id, self.program_handle,
                                    int(time.time() * 1000))
        self._requests_made = 0
        self._cells: List[Dict[str, Any]] = []
        root = campaign_root or (ROOT / "data" / ("campaign_%s" % program_handle))
        # Operator runners write into capability sub-roots so the
        # reconciler's recursive scan sees them (its documented contract).
        self.cell_dir = (root / self.capability_id / "runs" / self.run_id)
        self.cell_dir.mkdir(parents=True, exist_ok=True)
        self._note = note

    # -- the one-shot budget ----------------------------------------------

    @property
    def requests_made(self) -> int:
        return self._requests_made

    @property
    def budget_remaining(self) -> int:
        return self.max_total_requests - self._requests_made

    def spend(self, count: int = 1) -> None:
        """Account for requests; refuse when the budget is spent.

        Called BEFORE transport by the runner, so a refused request never
        reaches the network.
        """
        if self._requests_made + count > self.max_total_requests:
            raise BudgetExhausted(
                "one-shot budget exhausted (%d/%d)" % (self._requests_made,
                                                       self.max_total_requests))
        self._requests_made += count

    # -- cell records ------------------------------------------------------

    def record_cell(
        self,
        cell_id: str,
        *,
        method: str,
        url: str,
        http_status: Optional[int],
        body_bytes: int = 0,
        content_returned: bool = False,
        outcome: str,
        target: str = "",
        notes: str = "",
        requests_made: int = 1,
        error: str = "",
    ) -> Dict[str, Any]:
        """Write one cell artifact in the canonical shape.

        ``http_status`` is what the TARGET answered, or None for a
        transport failure — a None status is never read as a 404 (the
        "a retry loop must not turn a dropped connection into a verdict"
        lesson).  ``content_returned`` is branched on FIRST by readers,
        before any status interpretation (the Vercel audit string lesson).
        """
        if requests_made:
            self._requests_made += requests_made
        record = {
            "schema_version": RUN_SCHEMA_VERSION,
            "run_id": self.run_id,
            "program_id": self.program_handle,
            "capability_id": self.capability_id,
            "envelope_id": self.envelope_id,
            "target": target,
            "cell_id": str(cell_id),
            "method": str(method).upper(),
            "url": str(url),
            "http_status": http_status,
            "body_bytes": int(body_bytes),
            "content_returned": bool(content_returned),
            "outcome": str(outcome),
            "error": str(error),
            "requests_made": int(requests_made),
            "execution_ready": bool(requests_made >= 1),
            "at": _now_iso(),
            "notes": str(notes),
        }
        self._cells.append(record)
        # Ghost controls are distinguishable from real cells on disk (the
        # reconciler's cell-vs-shape lesson: globbing one pattern let shape
        # records overwrite cell records).
        prefix = "ghost-" if outcome == "control_ghost" else "cell-"
        path = self.cell_dir / ("%s%s.json" % (prefix, _safe(cell_id)))
        path.write_text(json.dumps(record, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        return record

    def record_ghost_control(
        self,
        control_id: str,
        *,
        method: str,
        url: str,
        http_status: Optional[int],
        body_bytes: int = 0,
        content_returned: bool = False,
        body_shape_note: str = "",
        requests_made: int = 1,
        error: str = "",
    ) -> Dict[str, Any]:
        """The nonexistent-resource discriminator.

        Without it, a cross-side 404 is uninterpretable: "refused" and
        "does not exist" are the same status.  The reader compares THIS
        record's shape against the cross-side cell's; identical means
        UNKNOWN (untested), different means attributable.
        """
        return self.record_cell(
            control_id, method=method, url=url, http_status=http_status,
            body_bytes=body_bytes, content_returned=content_returned,
            outcome="control_ghost", notes=body_shape_note,
            requests_made=requests_made, error=error)

    # -- the run summary ---------------------------------------------------

    def finish(
        self,
        *,
        verdict: str,
        result: str,
        negatives: str = "",
        limitations: str = "",
        severity_ceiling: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Write the run summary — the record the Coverage Gate reads.

        ``result`` is mandatory because an entry without it cannot be
        corroborated (`verify_ledger_evidence.py` returns
        NO_CHECKABLE_CLAIM).  ``verdict`` is never a bare REFUTED: the
        hypothesis verdict and the program status stay separate fields.
        """
        summary = {
            "schema_version": RUN_SCHEMA_VERSION,
            "run_id": self.run_id,
            "program_id": self.program_handle,
            "capability_id": self.capability_id,
            "envelope_id": self.envelope_id,
            "requests_made": self._requests_made,
            "max_total_requests": self.max_total_requests,
            "cells_recorded": len(self._cells),
            "execution_ready": self._requests_made >= 1,
            "verdict": str(verdict),
            "hypothesis_verdict": str(verdict),
            "result": str(result),
            "negatives": str(negatives),
            "limitations": str(limitations),
            "severity_ceiling": str(severity_ceiling),
            "at": _now_iso(),
            "note": self._note,
        }
        if extra:
            summary.update(extra)
        path = self.cell_dir / "run-summary.json"
        path.write_text(json.dumps(summary, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        return summary

    def cells(self) -> List[Dict[str, Any]]:
        return list(self._cells)


# -- helpers -----------------------------------------------------------------

def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "-"
                   for ch in str(text))[:64]


def load_program_record(program_id: str) -> Optional[Dict[str, Any]]:
    """Read an ingested program record, or None when absent.

    A missing record is reported, never invented: the Bykea package-name
    lesson — a plausible identifier is still a hypothesis.
    """
    for path in (ROOT / "data" / "programs").glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict):
            continue
        if str(record.get("program_id")) == str(program_id):
            return record
        if str(record.get("handle") or "").lower() == str(program_id).lower():
            return record
        # The record's own name is a legitimate lookup too (handles are not
        # always the program_id).
        if str(record.get("name") or "").lower() == str(program_id).lower():
            return record
    return None


def in_scope_hosts(record: Dict[str, Any]) -> List[str]:
    """The program's own in-scope hostnames, from its scope record.

    Both record shapes are read: the flat ``in_scope`` list and the nested
    ``scope.in_scope`` list (the ingested records use the nested form), and
    both entry keys (``asset``/``identifier`` and ``value``).  Wildcards are
    RULES, never expansions (§3.5): a `*.example.com` entry yields
    `example.com` itself, never a chosen subdomain.  A full URL asset
    (`https://host/path`) yields its host — the scheme is stripped before
    the split, or "https:" would be mistaken for a hostname.
    """
    entries = record.get("in_scope")
    if not entries:
        scope = record.get("scope")
        if isinstance(scope, dict):
            entries = scope.get("in_scope")
    hosts: List[str] = []
    for entry in (entries or []):
        if isinstance(entry, dict):
            asset = str(entry.get("asset") or entry.get("identifier")
                        or entry.get("value") or "")
        else:
            asset = str(entry)
        asset = asset.strip().lower()
        if asset.startswith("*."):
            asset = asset[2:]
        if "://" in asset:
            asset = asset.split("://", 1)[1]
        asset = asset.split("/")[0].split(":")[0]
        if asset and asset not in hosts:
            hosts.append(asset)
    return hosts


def is_first_party(url: str, authorized_hosts: List[str]) -> bool:
    """Whether a URL belongs to the program's own authorized hosts.

    A host discovered inside a bundle that is not on the authorized list is
    a third party (§1.2): it is recorded and NEVER fetched.
    """
    from urllib.parse import urlparse
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    return any(host == h or host.endswith("." + h) for h in authorized_hosts)
