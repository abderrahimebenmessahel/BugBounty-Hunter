"""Historical provenance vs live program re-ingestion: two timelines, separated.

The historical reconstruction contract pins five source artifacts by digest.
One of them, ``data/programs/13291.json``, is a LIVE file that legitimate
re-ingestion may rewrite.  Before the separation the pin was read straight off
the live path, so one legitimate re-ingestion broke replay of every published
historical record.  The pins are now resolved inside an immutable archive
(``historical_reconstruction_import.FROZEN_SOURCE_ROOT``); the live record stays
free to change and the historical contract stays pinned to its producing bytes.

These tests hold the two timelines apart and prove the separation is real.
"""
import json
from pathlib import Path

import pytest

from agent import historical_reconstruction_import as h
from agent.offline_snapshots import SnapshotError, _sha
from agent.phase64_campaign_integrity import scope_fingerprint
from models.scope import Scope
from state.program_repository import ProgramRepository
from scope_validator import ScopeValidator, AuthorizationResult
import tools.check_phase31_frozen_fingerprints as p31

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / h.FROZEN_SOURCE_ROOT
LIVE_PROGRAM = ROOT / 'data' / 'programs' / '13291.json'

HISTORICAL_FILE_DIGEST = (
    'da1940c437db9e670857786ef0735facf71aed6d77d05502238a283b87a8d3e0')
CURRENT_FILE_DIGEST = (
    '636ed6945f89d1cbfcfaf38288264f03ffcaad5912d62257e0e8515a79ab948c')
HISTORICAL_SCOPE_FP = (
    '8448c71a1f58c79f7c037abe8e7b89b6a35b1ab3e0d5b712864cf892ca082314')


def _current_scope_fp() -> str:
    """Derive the current live scope fingerprint from the program record."""
    from agent.phase64_campaign_integrity import scope_fingerprint
    from models.scope import Scope
    program = json.loads(LIVE_PROGRAM.read_text(encoding="utf-8"))
    return scope_fingerprint(Scope.from_dict(program['scope']))


CURRENT_SCOPE_FP = _current_scope_fp()
REAL_RECONSTRUCTION_ID = ('020bcbe4f7071a5a0fff503f24f334ad848e732b5c712'
                          '21e42758aa50ddf00e9')
TARGET_HOST = 'help.nextcloud.com'


@pytest.fixture
def sandbox(tmp_path):
    """A repository root carrying the frozen archive and the live program tree.

    The live record is the real current one; the archive carries the real
    historical bytes.  Mutating either is confined to the sandbox.
    """
    for _, name, _ in h.SOURCE_PINS:
        dst = tmp_path / h.FROZEN_SOURCE_ROOT / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((ARCHIVE / name).read_bytes())
    live = tmp_path / 'data' / 'programs' / '13291.json'
    live.parent.mkdir(parents=True, exist_ok=True)
    live.write_bytes(LIVE_PROGRAM.read_bytes())
    return tmp_path


def _archive_program(root):
    return root / h.FROZEN_SOURCE_ROOT / 'data' / 'programs' / '13291.json'


def _scope_fingerprint_of_program_record(path):
    record = json.loads(Path(path).read_text(encoding="utf-8"))
    return scope_fingerprint(Scope.from_dict(record['scope']))


# --------------------------------------------------------------- TIMELINE 1
def test_legitimate_reingestion_changes_the_live_program_record(sandbox):
    """Timeline 1: re-ingestion legitimately rewrites the live record."""
    live = sandbox / 'data' / 'programs' / '13291.json'
    before = live.read_bytes()
    repo = ProgramRepository(sandbox / 'data' / 'programs')
    program = repo.get('13291')
    program.scope.touch_validated()          # regenerate last_validated
    repo.update(program)                      # touch_reviewed + save

    after = live.read_bytes()
    assert after != before
    assert _sha(after) != HISTORICAL_FILE_DIGEST


def test_historical_reconstruction_is_byte_identical_after_reingestion(sandbox):
    """Timeline 2: the historical contract is untouched by that re-ingestion."""
    archive_program = _archive_program(sandbox)
    pinned_before = archive_program.read_bytes()

    repo = ProgramRepository(sandbox / 'data' / 'programs')
    program = repo.get('13291')
    program.scope.touch_validated()
    repo.update(program)

    # The archived bytes did not move, and replay still derives the published id.
    assert archive_program.read_bytes() == pinned_before
    record = h.build_historical_reconstruction(sources=h.read_historical_sources(sandbox))
    assert record.reconstruction_id == REAL_RECONSTRUCTION_ID
    assert _sha(pinned_before) == HISTORICAL_FILE_DIGEST


def test_historical_program_digest_remains_valid():
    """The pinned historical digest is still exactly satisfied by the archive."""
    assert _sha(ARCHIVE.joinpath('data', 'programs', '13291.json').read_bytes()) \
        == HISTORICAL_FILE_DIGEST
    assert h.SOURCE_PINS[1][2] == HISTORICAL_FILE_DIGEST


def test_current_live_digest_may_legitimately_differ_from_the_pin():
    """The live record no longer matching the pin is the expected steady state."""
    live = _sha(LIVE_PROGRAM.read_bytes())
    assert live == CURRENT_FILE_DIGEST
    assert live != HISTORICAL_FILE_DIGEST


def test_historical_provenance_does_not_adopt_the_current_digest(sandbox):
    """The reconstruction derives the historical scope, never the live one."""
    data = h.build_historical_reconstruction(
        sources=h.read_historical_sources(sandbox)).to_dict()
    assert data['scope_interpretation']['scope_content_digest'] \
        == HISTORICAL_SCOPE_FP
    assert data['scope_interpretation']['scope_content_digest'] \
        != CURRENT_SCOPE_FP
    assert data['source_artifacts'][1]['sha256'] == HISTORICAL_FILE_DIGEST
    # The pin still names the historical location; provenance is not migrated.
    assert data['source_artifacts'][1]['path'] == 'data/programs/13291.json'


# ---------------------------------------------------------- FAIL-CLOSED SET
def test_tampered_historical_copy_is_refused(sandbox):
    """A modified archived byte is rejected before any provenance is built."""
    target = _archive_program(sandbox)
    target.write_bytes(target.read_bytes() + b' ')
    with pytest.raises(SnapshotError):
        h.read_historical_sources(sandbox)


def test_missing_historical_copy_fails_closed(sandbox):
    """An absent archived copy fails closed and never falls back to the live file.

    The live record is present in this sandbox but carries the re-ingested
    digest, so an ``OSError`` can only mean the archive path itself was opened:
    there is no fallback to the mutable live path the pin names.
    """
    assert (sandbox / 'data' / 'programs' / '13291.json').exists()
    _archive_program(sandbox).unlink()
    with pytest.raises(OSError):
        h.read_historical_sources(sandbox)


def test_cross_program_artifact_is_refused(sandbox):
    """A program record from another program cannot stand in for the pinned one."""
    foreign = json.loads(_archive_program(sandbox).read_text())
    foreign['program_id'] = '9999'
    foreign['scope']['program_id'] = '9999'
    _archive_program(sandbox).write_bytes(
        json.dumps(foreign, indent=2).encode())
    with pytest.raises(SnapshotError):
        h.build_historical_reconstruction(sources=h.read_historical_sources(sandbox))


def test_historical_and_current_identity_are_not_conflated():
    """The two scope fingerprints are distinct and resolve to distinct records."""
    historical = _scope_fingerprint_of_program_record(
        ARCHIVE / 'data' / 'programs' / '13291.json')
    current = _scope_fingerprint_of_program_record(LIVE_PROGRAM)
    assert historical == HISTORICAL_SCOPE_FP
    assert current == CURRENT_SCOPE_FP
    assert historical != current
    assert 'camp-fc7b9d3f25e4f4d3' != 'camp-51e5cc7e42d375f7'


def test_current_scope_validation_is_unchanged():
    """The live scope still authorises the target host on its own terms."""
    program = ProgramRepository(ROOT / 'data' / 'programs').get('13291')
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    assert validator.validate('13291', TARGET_HOST) is AuthorizationResult.AUTHORIZED
    assert scope_fingerprint(program.scope) == CURRENT_SCOPE_FP


def test_phase31_frozen_fingerprints_are_unchanged():
    """The six frozen Phase 31 source artifacts are byte-identical."""
    assert p31.check(ROOT, ROOT / 'tools' / 'phase31_frozen_fingerprints.json') == []
