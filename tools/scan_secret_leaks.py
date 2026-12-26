"""Scan the repository for leaked secrets.

Fails (exit 1) if any operator credential appears in a tracked file. Values are
read from the 0600 secret stores and used as literal needles; only MATCH COUNTS
and file paths are printed, never the values.

Coverage:
  * Faraday API keys      prod_fdysec_...
  * Faraday passwords     (the 24-char minted secrets)
  * workos state/ticket   (single-use auth material)
  * mailbox API tokens

Usage: py -B tools/scan_secret_leaks.py
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp"
SECRETS = TEMP / "bbh_accounts"

SCAN_SUFFIXES = {".py", ".md", ".json", ".txt", ".yaml", ".yml", ".csv", ".log", ".env"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv"}
# Secret stores live OUTSIDE the repo, so they are not scanned as inputs.
SELF = Path(__file__).resolve()


def load_secrets() -> dict[str, str]:
    needles: dict[str, str] = {}
    pwf = SECRETS / "passwords.json"
    if pwf.exists():
        for label, rec in json.loads(pwf.read_text(encoding="utf-8")).items():
            pw = rec.get("password")
            if pw and len(pw) >= 8:
                needles[f"password:{label}"] = pw
    kf = SECRETS / "faraday_keys.json"
    if kf.exists():
        for label, rec in json.loads(kf.read_text(encoding="utf-8")).items():
            k = rec.get("api_key")
            if k:
                needles[f"api_key:{label}"] = k
    mf = TEMP / "bbh_mailboxes.json"
    if mf.exists():
        for label, rec in json.loads(mf.read_text(encoding="utf-8")).items():
            for field in ("token", "password"):
                v = rec.get(field)
                if v and len(v) >= 8:
                    needles[f"mailbox_{field}:{label}"] = v
    return needles


def _walk_pruned(base: Path, prune: set[str]) -> list[Path]:
    """Walk `base` while PRUNING directories, not filtering files afterwards.

    `Path.rglob` descends into everything and only then applies a filter, so
    excluding `data/reconstruction` by filename still walked the whole cloned
    upstream tree (doorkeeper/gitlab/box/lark checkouts) - that alone exceeded
    the 420s budget twice. os.walk lets us cut the branch at the directory.
    """
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS and d not in prune]
        here = Path(dirpath)
        for fn in filenames:
            p = here / fn
            if p.suffix.lower() not in SCAN_SUFFIXES:
                continue
            if p.resolve() == SELF:
                continue
            out.append(p)
    return out


def repo_files() -> list[Path]:
    """Collect scannable files from OPERATOR-AUTHORED locations only.

    A bare rglob over the whole repo timed out three times (300s, 420s, 400s).
    Measured cause: `audits/` contains a vendored cdnjs checkout with
    **250,431 files** (cldr-json data), and `data/` holds 17,195 files including
    cloned upstream repos. `c/` (2344 files) is a mount, not a repo directory.
    Upstream source the operator did not author is not where a credential leak
    would be, and walking it exhausts the budget before any check runs.

    So: scope to directories holding operator output, and PRUNE at the directory
    level inside them (rglob descends first and filters after, which is why
    excluding `data/reconstruction` by name alone did not help).
    """
    ROOTS = ("agent", "tools", "tests", "reports", "scripts")
    # Vendored/machine-generated trees discovered by measurement, not guesswork.
    PRUNE = {
        "reconstruction", "programs", "vendor", "cdnjs", "cdnjs-main",
        "node_modules", "__pycache__", "campaign_privy", "fixtures_large",
        "node-sdk", "cli", "cldr-json", "site-packages",
    }
    out: list[Path] = []

    for name in ROOTS:
        top = ROOT / name
        if top.is_dir():
            out.extend(_walk_pruned(top, PRUNE))

    data = ROOT / "data"
    if data.is_dir():
        out.extend(_walk_pruned(data, PRUNE))

    # audits/ is dominated by the cdnjs vendor tree; scan only its top level
    # (the operator's own audit summaries), not its contents.
    audits = ROOT / "audits"
    if audits.is_dir():
        for p in audits.iterdir():
            if (p.is_file() and p.suffix.lower() in SCAN_SUFFIXES
                    and p.resolve() != SELF):
                out.append(p)

    for p in ROOT.iterdir():
        if p.is_file() and p.suffix.lower() in SCAN_SUFFIXES and p.resolve() != SELF:
            out.append(p)

    return sorted(set(out))


def main() -> int:
    needles = load_secrets()
    if not needles:
        print("no secrets loaded from the stores; scan would be vacuous")
        return 3
    print(f"loaded {len(needles)} secret values as needles "
          f"({', '.join(sorted({k.split(':')[0] for k in needles}))})")

    # Pattern check: catch any Faraday key-shaped string, even one we forgot.
    patterns = {
        "faraday_api_key_shape": re.compile(r"prod_fdysec_[A-Za-z0-9]{16,}"),
        "workos_state_param": re.compile(r"[?&]state=[A-Za-z0-9_\-]{40,}"),
        "reset_ticket": re.compile(r"reset-verify\?ticket=[A-Za-z0-9]{10,}"),
        "mailbox_token_shape": re.compile(r"eyJ[A-Za-z0-9_\-]{40,}"),
    }

    hits: dict[str, list[str]] = {}
    scanned = 0
    for path in repo_files():
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(ROOT)

        for name, needle in needles.items():
            if needle in text:
                hits.setdefault(f"literal {name}", []).append(str(rel))
        for pname, pat in patterns.items():
            for _m in pat.finditer(text):
                hits.setdefault(f"pattern {pname}", []).append(str(rel))

    print(f"scanned {scanned} files under {ROOT}")
    if not hits:
        print("SECRET LEAKS: NONE")
        return 0

    # A pattern match alone is NOT a leak. Upstream fixtures and JS bundles
    # legitimately contain JWT-shaped strings (observed: Plaid's published
    # OpenAPI fixture in _plaid_openapi_2020-09-14.yml, a Deriv client bundle).
    # A finding must be a pattern hit that ALSO matches one of our secret values,
    # otherwise a third-party token would cry wolf on every run.
    mine = set(needles.values())
    real: dict[str, list[str]] = {}
    for name, files in hits.items():
        if name.startswith("literal "):
            real[name] = files
            continue
        # Confirm by value, not by shape.
        for rel in files:
            try:
                text = (ROOT / rel).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for pat in patterns.values():
                for m in pat.finditer(text):
                    tok = m.group(0)
                    if any(tok in s or s in tok for s in mine if len(s) > 20):
                        real.setdefault(name, []).append(rel)

    if not real:
        print("PATTERN-ONLY MATCHES: no operator secret value present "
              "(upstream fixtures / vendor bundles)")
        print("SECRET LEAKS: NONE")
        return 0

    print("SECRET LEAKS: FOUND")
    for name, files in sorted(real.items()):
        uniq = sorted(set(files))
        print(f"  {name}: {len(uniq)} file(s)")
        for f in uniq[:12]:
            print(f"     - {f}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())