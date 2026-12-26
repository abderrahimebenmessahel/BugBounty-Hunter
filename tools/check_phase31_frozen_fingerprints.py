#!/usr/bin/env python3
"""Fail-closed integrity check for the six frozen Phase 31 artifacts.

Run this before declaring any milestone or phase complete:
    python tools/check_phase31_frozen_fingerprints.py
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path


DEFAULT_MANIFEST = "tools/phase31_frozen_fingerprints.json"


class ManifestError(ValueError):
    """The fingerprint manifest is malformed and therefore cannot authorize a pass."""


def load_manifest(path: Path) -> dict[str, str]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"unable to read manifest {path}: {exc}") from exc
    if payload.get("schema_version") != 1 or payload.get("phase") != "31":
        raise ManifestError("manifest must declare schema_version=1 and phase='31'")
    if payload.get("algorithm") != "sha256":
        raise ManifestError("manifest algorithm must be sha256")
    artifacts = payload.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        raise ManifestError("manifest artifacts must be a non-empty object")
    for relative_path, fingerprint in artifacts.items():
        if not isinstance(relative_path, str) or not isinstance(fingerprint, str):
            raise ManifestError("artifact paths and fingerprints must be strings")
        candidate = Path(relative_path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise ManifestError(f"unsafe artifact path: {relative_path!r}")
        if len(fingerprint) != 64 or any(char not in "0123456789abcdefABCDEF" for char in fingerprint):
            raise ManifestError(f"invalid SHA-256 fingerprint for {relative_path}")
    return artifacts


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def check(root: Path, manifest: Path) -> list[str]:
    artifacts = load_manifest(manifest)
    failures: list[str] = []
    for relative_path in sorted(artifacts):
        expected = artifacts[relative_path].upper()
        target = root / relative_path
        if not target.is_file():
            failures.append(f"MISSING file={relative_path} expected={expected} actual=<missing>")
            continue
        actual = sha256(target)
        if actual != expected:
            failures.append(f"MISMATCH file={relative_path} expected={expected} actual={actual}")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed Phase 31 frozen-artifact integrity check")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    manifest = (args.manifest or root / DEFAULT_MANIFEST).resolve()
    try:
        failures = check(root, manifest)
    except ManifestError as exc:
        print(f"PHASE31_FROZEN_CHECK FAILED: {exc}", file=sys.stderr)
        return 2
    if failures:
        print("PHASE31_FROZEN_CHECK FAILED", file=sys.stderr)
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print("PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
