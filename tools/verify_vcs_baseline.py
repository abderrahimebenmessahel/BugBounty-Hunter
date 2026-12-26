"""A9 / D2 evaluated mechanically from the version-controlled baseline.

Why this exists
---------------
The W6 acceptance matrix declares two criteria `blocked`:

* **A9 — Ownership respected**: "needs ``--changed-paths`` plus a
  version-controlled tree".
* **D2 — No gate reordered or weakened**: "needs an integrity-critical diff
  against a known baseline".

Both blockers were the same fact: the engine was untracked (B-1), so neither a
changed-path list nor a diff could be produced.  The source baseline commit
removes that cause.  This tool performs the two evaluations from git, so the
matrix's own `blocked` rows are no longer the last word — and, deliberately,
both checks **can fail**, which is what makes them an evaluation rather than a
rubber stamp.

What each check does, and what it does NOT do
---------------------------------------------
**A9** parses `docs/program/OWNERSHIP.md`'s write-set code blocks into path
globs, and requires every path in `git diff --name-only <base>..<head>` to be
attributable to exactly one of:

* a model write set in that registry,
* a shared path the charter grants to every participant (`tests/`, `docs/`,
  `patches/`), or
* a documented handoff root document, mapped to the workstream that authored it.

An unattributable path is a FAIL that names it.

**D2** is a *structural* check and says so.  The engine was born untracked, so
**no historical engine baseline exists** to diff an older gate against; claiming
a semantic "nothing was weakened" diff would be dishonest.  What is checkable:

1. the six frozen Phase 31 artifacts still match their pinned SHA-256 manifest;
2. every integrity-critical file still contains each gate symbol that
   implements its guarantee (a removed gate removes its symbol);
3. the integrity-critical gate tests still pass (delegated to the suite, which
   A1/B4/D4 already cover).

A missing symbol, or a frozen-artifact mismatch, is a FAIL naming the file and
symbol.

Nothing here contacts a network, reads a credential, or writes to the tree.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

VCS_BASELINE_SCHEMA_VERSION = "bbh-vcs-baseline-v1"

OWNERSHIP_DOC = "docs/program/OWNERSHIP.md"
FROZEN_MANIFEST = "tools/phase31_frozen_fingerprints.json"

#: Paths every participant may write (the charter grants tests and docs; the
#: patches directory holds reviewed, separately-applied patch files).
SHARED_PREFIXES = ("tests/", "docs/", "patches/")

#: Root handoff documents and the workstream that authored them.
HANDOFF_OWNERS: Dict[str, str] = {
    "SEMANTIC_CONTRACTS_READY.md": "W2",
    "SEMANTIC_CONTRACT_INTEGRATION_GUIDE.md": "W2",
    "W3_ADAPTIVE_RESEARCH_READY.md": "W3",
    "W3_INTEGRATION_CONTRACT.md": "W3",
    "SAFETY_PERFORMANCE_HANDOFF_2026-11-29.md": "W5",
}

#: Domain defaults, applied ONLY when no explicit write-set entry matches.
#: Each is traceable to `docs/program/OWNERSHIP.md`:
#:   * ``agent/``      - §2 omission clause ("everything else in agent/ is
#:                       frozen to Model 1 unless amended in writing")
#:   * ``bugbounty/``  - §2 Model 1 (gui, run_supervisor, cli)
#:   * ``ingestion/``  - §2 Model 4 (`ingestion/*`)
DOMAIN_OWNERS: Tuple[Tuple[str, str], ...] = (
    ("agent/", "model-1 (OWNERSHIP.md §2 omission clause)"),
    ("bugbounty/", "model-1 (OWNERSHIP.md §2)"),
    ("ingestion/", "model-4 (OWNERSHIP.md §2)"),
)

#: For each integrity-critical file, the symbols that implement its guarantee.
#: A gate that is removed or renamed loses its symbol; that is the detectable
#: signal.  This is a structural check, never a semantic proof.
GATE_SYMBOLS: Dict[str, Tuple[str, ...]] = {
    "agent/guardian.py": ("class Guardian", "check_authorization",
                          "register_envelope", "consume_budget"),
    "agent/campaign_manager.py": ("def execute", "assert_transition",
                                  "transition_allowed"),
    "agent/campaign_preparation.py": ("execute_authorized_operation",
                                      "def issue_operation",
                                      "def record_execution_approval",
                                      "def execution_approval_valid"),
    "agent/campaign_authorization_envelope.py": ("_envelope_fingerprint",
                                                 "validate_campaign_envelope",
                                                 "validate_operation"),
    "agent/live_authorization.py": ("validate_live_authorization",),
    "agent/live_scope_gate.py": ("validate_live_request",
                                 "validate_redirect_destination"),
    "agent/authorized_operation_capabilities.py": ("CAPABILITY_INDEX",),
    "agent/controlled_execution.py": ("class ResearchExecutor",),
    "agent/independent_reproduction.py": ("def recipe_digest",),
    "scope_validator.py": ("class ScopeValidator",),
}


class VcsBaselineError(ValueError):
    """The evaluation could not be performed; never reported as a pass."""

    __test__ = False


# ---------------------------------------------------------------------------
# git
# ---------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", *args], cwd=str(repo),
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise VcsBaselineError(
            "git %s failed: %s" % (" ".join(args),
                                   (result.stderr or "").strip()[:200]))
    return result.stdout


def changed_paths(repo: Path, base: str, head: str = "HEAD") -> List[str]:
    """Every path the baseline commit adds or modifies, relative and sorted."""
    out = _git(repo, "diff", "--name-only", "%s..%s" % (base, head))
    return sorted(path.strip() for path in out.splitlines() if path.strip())


def file_at(repo: Path, rev: str, path: str) -> str:
    return _git(repo, "show", "%s:%s" % (rev, path))


# ---------------------------------------------------------------------------
# A9 — ownership
# ---------------------------------------------------------------------------


def ownership_registry(repo: Path) -> List[str]:
    """The write-set path globs declared in OWNERSHIP.md's code blocks.

    A block may put one path per line or several space-separated paths on one
    line (the Model 6 tools entry does the latter), and may annotate an entry
    after ``#``.  A token qualifies as a path when it contains a separator,
    carries a file extension, names an existing directory, or is a glob.
    """
    text = (repo / OWNERSHIP_DOC).read_text(encoding="utf-8")
    entries: List[str] = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_block = not in_block
            continue
        if not in_block or not stripped:
            continue
        body = stripped.split("#", 1)[0]
        for token in body.split():
            is_path = ("/" in token or "*" in token or "." in token
                       or (repo / token).is_dir())
            if is_path:
                entries.append(token.rstrip("/"))
    return sorted(set(entries))


def _matches(path: str, entry: str) -> bool:
    """Does one changed path fall inside a registry entry?

    Registry entries are exact paths, directories, or globs.  OWNERSHIP.md uses
    globs in the middle of a token (``tools/*verif*``, ``agent/chain_*.py``), so
    a plain prefix test is not enough: a glob entry is matched with
    ``fnmatch`` against the whole path.
    """
    if "*" in entry:
        import fnmatch
        return fnmatch.fnmatchcase(path, entry)
    return path == entry or path.startswith(entry + "/")


def attribute(path: str, registry: Sequence[str]) -> str:
    """The owner of one path, or '' when nothing documented claims it.

    Precedence is by SPECIFICITY, not by sort order — ``tools/*verif*`` must
    beat the ``tools/`` domain default, or a broad default silently swallows
    every specific claim:

    1. an explicit glob (``tools/*verif*``, ``agent/chain_*.py``),
    2. an explicit file path (``agent/guardian.py``),
    3. a directory entry (``tools``, ``models``),
    4. the documented handoff authorship, then the domain default.

    A path outside all of them is unattributable — which is what the check
    exists to find.
    """
    if any(path.startswith(prefix) for prefix in SHARED_PREFIXES):
        return "shared"

    globs = [e for e in registry if "*" in e and _matches(path, e)]
    if globs:
        return sorted(globs, key=len, reverse=True)[0]
    files = [e for e in registry if "/" in e and "*" not in e
             and _matches(path, e)]
    if files:
        return sorted(files, key=len, reverse=True)[0]
    dirs = [e for e in registry if "/" not in e and _matches(path, e)]
    if dirs:
        return sorted(dirs, key=len, reverse=True)[0]

    if path in HANDOFF_OWNERS:
        return "handoff:%s" % HANDOFF_OWNERS[path]
    for prefix, owner in DOMAIN_OWNERS:
        if path.startswith(prefix):
            return owner
    return ""


def evaluate_a9(repo: Path, base: str, head: str = "HEAD") -> Dict[str, object]:
    """Every changed path must be attributable.  Unattributable ⇒ FAIL."""
    registry = ownership_registry(repo)
    paths = changed_paths(repo, base, head)
    unattributed = [p for p in paths if not attribute(p, registry)]
    by_owner: Dict[str, int] = {}
    for path in paths:
        owner = attribute(path, registry) or "<unattributed>"
        by_owner[owner] = by_owner.get(owner, 0) + 1
    return {
        "criterion": "A9",
        "status": "PASS" if not unattributed else "FAIL",
        "changed": len(paths),
        "registry_entries": len(registry),
        "unattributed": unattributed,
        "by_owner": dict(sorted(by_owner.items())),
        "detail": ("every changed path is attributable"
                   if not unattributed else
                   "%d unattributable path(s): %s"
                   % (len(unattributed), ", ".join(unattributed[:10]))),
    }


# ---------------------------------------------------------------------------
# D2 — integrity-critical structure and frozen equality
# ---------------------------------------------------------------------------


def frozen_status(repo: Path) -> Dict[str, object]:
    """Compare the six frozen artifacts against the pinned SHA-256 manifest."""
    manifest = json.loads((repo / FROZEN_MANIFEST).read_text(encoding="utf-8"))
    if manifest.get("phase") != "31" or manifest.get("algorithm") != "sha256":
        raise VcsBaselineError("the frozen manifest is not a phase-31 sha256 map")
    mismatches: List[str] = []
    checked = 0
    for relative, expected in (manifest.get("artifacts") or {}).items():
        path = repo / relative
        if not path.is_file():
            mismatches.append("%s: missing" % relative)
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        checked += 1
        if actual.upper() != str(expected).upper():
            mismatches.append("%s: digest differs" % relative)
    return {"checked": checked, "mismatches": mismatches}


def missing_symbols(texts: Dict[str, str]) -> List[str]:
    """Every gate symbol whose file no longer contains it."""
    missing: List[str] = []
    for relative, symbols in GATE_SYMBOLS.items():
        text = texts.get(relative)
        if text is None:
            missing.append("%s: file absent" % relative)
            continue
        for symbol in symbols:
            if symbol not in text:
                missing.append("%s: %r" % (relative, symbol))
    return missing


def evaluate_d2(repo: Path, base: str, head: str = "HEAD") -> Dict[str, object]:
    """Frozen equality plus gate-symbol presence.  Either missing ⇒ FAIL.

    ``base`` is reported for provenance only: the engine was untracked at the
    base, so no older engine exists to diff against and this check must not
    pretend to compare one.
    """
    frozen = frozen_status(repo)
    texts: Dict[str, str] = {}
    for relative in GATE_SYMBOLS:
        try:
            texts[relative] = file_at(repo, head, relative)
        except VcsBaselineError:
            texts.pop(relative, None)
    missing = missing_symbols(texts)
    engine_at_base = []
    for relative in GATE_SYMBOLS:
        try:
            file_at(repo, base, relative)
            engine_at_base.append(relative)
        except VcsBaselineError:
            continue
    ok = not frozen["mismatches"] and not missing
    return {
        "criterion": "D2",
        "status": "PASS" if ok else "FAIL",
        "frozen_checked": frozen["checked"],
        "frozen_mismatches": frozen["mismatches"],
        "gate_symbols_checked": sum(len(v) for v in GATE_SYMBOLS.values()),
        "missing_symbols": missing,
        "integrity_files_present_at_base": len(engine_at_base),
        "detail": (
            "six frozen artifacts identical and every gate symbol present; this "
            "is a STRUCTURAL check -- the engine was untracked at the base, so "
            "no older engine exists to diff against and no semantic comparison "
            "is claimed"
            if ok else
            "frozen mismatches: %s; missing gate symbols: %s"
            % (frozen["mismatches"], missing)),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate A9 (ownership) and D2 (gate integrity) from git.")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--base", required=True,
                        help="the pre-baseline commit (e.g. master)")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    a9 = evaluate_a9(repo, args.base, args.head)
    d2 = evaluate_d2(repo, args.base, args.head)
    report = {
        "schema_version": VCS_BASELINE_SCHEMA_VERSION,
        "base": args.base,
        "head": args.head,
        "criteria": [a9, d2],
        "accepted": sum(1 for row in (a9, d2) if row["status"] == "PASS"),
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for row in (a9, d2):
            print("%-3s %-5s %s" % (row["criterion"], row["status"],
                                    row["detail"][:160]))
        print("accepted: %d of 2" % report["accepted"])
    return 0 if report["accepted"] == 2 else 1


if __name__ == "__main__":
    sys.exit(main())
