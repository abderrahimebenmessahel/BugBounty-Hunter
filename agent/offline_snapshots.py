"""Offline, append-only Program/Scope snapshots and explicit operation pins.

No source lookup, recapture, target discovery, authorization, or network access.
Capture accepts immutable Scope JSON bytes and an independently designated
fingerprint; callers must obtain that expectation independently of mutable source
objects. Only Program identity is retained; the complete Scope.to_dict() schema
(including metadata) is retained without value normalization. JSON member order
and whitespace are not identity-bearing; array order and all string content are.

Engineering bounds: 1 MiB Scope, 2 MiB stored record, 1024 total Scope list entries,
8 KiB per string, 256-byte identifiers, JSON depth 8 and 16384 nodes. 1024 assets
at roughly nine JSON nodes each fit the node budget; 8 KiB accommodates long URLs
and metadata while the 1 MiB aggregate cap prevents multiplying that allowance
without bound. Envelope space and ASCII escapes have separate caps. These are
explicit local research-record budgets, not platform limits: refuse larger
records rather than truncate authority. Immutable input bytes are the capture
boundary, NOT an atomic repository loader. The file cap precedes parsing, nesting is checked before
JSON decoding, and canonical serialization is also capped (ASCII escapes expand).

Security boundary: trusted local filesystem, not tamper-proof/authenticated
storage. Atomic create-if-absent uses a unique fsynced temporary file and hard
link, with no replace fallback. Directory durability across power loss is NOT
guaranteed. No overwrite, delete, garbage collection, source precedence or
fallback API is provided. Recognized credential syntax is refused in strings;
arbitrary free-text secrets cannot reliably be detected. Callers must provide
credential-free scope metadata, never raw response bodies or credentials.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit, parse_qsl

from models.program import Platform
from models.scope import AssetType, Scope, ScopeRestriction

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SCOPE_BYTES = 1024 * 1024
MAX_ENTRIES = 1024
MAX_STRING_BYTES = 8192
MAX_ID_BYTES = 256
MAX_DEPTH = 8
MAX_NODES = 16384
SNAPSHOT_VERSION = 1
BINDING_VERSION = 1
POLICY_VERSION = 'operation-pinned-offline-snapshot-v1'


class SnapshotError(ValueError):
    """Base fail-closed error. Messages never include supplied payload values."""


class SnapshotValidationError(SnapshotError):
    """Supplied record, schema, digest or expectation is invalid."""


class SnapshotMissingError(SnapshotError):
    """An explicitly designated retained record is absent."""


class SnapshotCorruptError(SnapshotError):
    """A retained record is malformed or inconsistent with its key."""


class SnapshotConflictError(SnapshotError):
    """An immutable record or explicit designation conflicts."""


class SnapshotStorageError(SnapshotError):
    """Safe local storage operation failed; there is no weaker fallback."""


#: Scope keys that are PROVENANCE, not scope.  They move on a re-read
#: without the scope itself changing, so they are excluded from the
#: DIGEST while remaining part of the CAPTURED bytes.
_NON_IDENTITY_SCOPE_KEYS = frozenset({'last_validated', 'notes'})

_SCOPE_KEYS = frozenset({
    'program_id', 'in_scope', 'out_of_scope', 'allowed_types', 'restrictions',
    'testing_limitations', 'notes', 'source', 'last_validated', 'semantics_version',
})
_ASSET_KEYS = frozenset({'value', 'asset_type', 'description', 'authoritative_value'})
# is_url_base is optional: it defaults to False when absent, so records
# captured before the declared-API-base marker exist still validate and keep
# their existing fingerprint byte-for-byte.
_ASSET_OPTIONAL_KEYS = frozenset({'is_url_base'})
_SNAPSHOT_KEYS = frozenset({
    'snapshot_version', 'snapshot_id', 'program_id', 'platform', 'scope',
    'scope_fingerprint', 'origin', 'policy_version',
})
_BINDING_KEYS = frozenset({
    'binding_version', 'operation_id', 'expected_program_id', 'expected_platform',
    'expected_snapshot_id', 'expected_scope_fingerprint', 'policy_version',
})
_PLATFORMS = frozenset(p.value for p in Platform)
_ASSET_TYPES = frozenset(a.value for a in AssetType)
_RESTRICTIONS = frozenset(r.value for r in ScopeRestriction)
_DIGEST = re.compile(r'[0-9a-f]{64}\Z')
_SENSITIVE_KEY = re.compile(
    r'(?i)(?:authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|'
    r'(?:access|refresh|id|auth)[-_ ]?token|token|api[-_ ]?key|x[-_ ]?api[-_ ]?key|'
    r'password|passwd|secret|client[-_]?secret|session[-_]?id|signature|'
    r'x[-_]amz[-_]credential|x[-_]amz[-_]signature)\Z'
)
_CREDENTIAL = re.compile(
    r'(?i)(?:\b(?:bearer|basic)\s+\S+|'
    r'\b(?:authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|'
    r'(?:access|refresh|id|auth)[-_ ]?token|token|api[-_ ]?key|x[-_ ]?api[-_ ]?key|'
    r'password|passwd|secret|client[-_]?secret|session[-_]?id)\s*[:=]\s*\S+|'
    r'-----BEGIN(?: [A-Z0-9]+)? PRIVATE KEY-----)'
)
# The URL-like token may not cross a Markdown link's ``](`` separator: doing so
# hands urlsplit a netloc containing ``]``, which it rejects as an invalid IPv6
# literal, so a scope description that merely cites a URL in Markdown would be
# refused as malformed.  Stopping the match at that separator keeps each link
# whole and still leaves both sides of it to be inspected for credentials.
_URL = re.compile(r'(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//(?:(?!\]\()[^\s<>"\'])+')


def _fail(message: str) -> None:
    raise SnapshotValidationError(message)


def _credential_free(value: str) -> None:
    # One percent-decoding pass also recognizes URL-encoded credential labels.
    decoded = unquote(value)
    if _CREDENTIAL.search(decoded):
        _fail('recognized credential-bearing string refused')
    for match in _URL.finditer(decoded):
        try:
            parsed = urlsplit(match.group())
        except ValueError:
            _fail('malformed URL-like string')
        if '@' in parsed.netloc:
            _fail('URL user information refused')
        for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
            if _SENSITIVE_KEY.fullmatch(key):
                _fail('credential-bearing URL query refused')


def _string(value, *, identifier: bool = False, nonempty: bool = False) -> None:
    if type(value) is not str:
        _fail('expected string')
    try:
        size = len(value.encode('utf-8', errors='strict'))
    except UnicodeError:
        _fail('invalid Unicode string')
    if size > (MAX_ID_BYTES if identifier else MAX_STRING_BYTES):
        _fail('string exceeds limit')
    if (identifier or nonempty) and not value.strip():
        _fail('empty identity or asset value')
    if identifier and (value != value.strip() or any(ord(c) < 32 for c in value)):
        _fail('invalid identifier')
    _credential_free(value)


def _timestamp(value) -> None:
    # last_validated is timestamp text retained verbatim, but it must remain a
    # bounded one-line identifier-like string so it cannot smuggle control data.
    if type(value) is not str or not value or value != value.strip():
        _fail('last_validated must be bounded timestamp text without whitespace edges')
    if any(ord(c) < 32 or c in ' \t' for c in value):
        _fail('last_validated must not contain whitespace or control characters')
    if len(value.encode('utf-8')) > MAX_ID_BYTES:
        _fail('last_validated exceeds limit')


def _digest(value) -> None:
    if type(value) is not str or not _DIGEST.fullmatch(value):
        _fail('expected lowercase SHA256 digest')


def _keys(value, keys, optional=frozenset()) -> None:
    if type(value) is not dict:
        _fail('JSON object schema mismatch')
    extra = set(value) - keys - optional
    missing = keys - set(value)
    if extra or missing:
        _fail('JSON object schema mismatch')


def _version(value, expected: int) -> None:
    if type(value) is not int or value != expected:
        _fail('unsupported or incorrectly typed version')


def _enum(value, choices) -> None:
    if type(value) is not str or value not in choices:
        _fail('unsupported or incorrectly typed enum')


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('utf-8')


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail('duplicate JSON object member')
        result[key] = value
    return result


def _no_number(_):
    _fail('non-integer JSON number refused')


def _integer(value):
    if len(value) > 9:
        _fail('JSON integer exceeds limit')
    return int(value)


def _parse(payload: bytes, limit: int = MAX_FILE_BYTES) -> dict:
    if type(payload) is not bytes or len(payload) > limit:
        _fail('expected bounded immutable JSON bytes')
    try:
        text = payload.decode('utf-8', errors='strict')
        # Bound nesting before json.loads can recurse. Quotes/escapes matter.
        depth = 0
        quoted = escaped = False
        for char in text:
            if quoted:
                if escaped:
                    escaped = False
                elif char == '\\':
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in '[{':
                depth += 1
                if depth > MAX_DEPTH:
                    _fail('JSON nesting exceeds limit')
            elif char in ']}':
                depth -= 1
        value = json.loads(text, object_pairs_hook=_pairs, parse_int=_integer,
                           parse_float=_no_number, parse_constant=_no_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        _fail('invalid UTF-8 JSON')
    count = 0
    stack = [value]
    while stack:
        item = stack.pop()
        count += 1
        if count > MAX_NODES:
            _fail('JSON node count exceeds limit')
        if type(item) is dict:
            stack.extend(item.keys())
            stack.extend(item.values())
        elif type(item) is list:
            if len(item) > MAX_ENTRIES:
                _fail('JSON array exceeds limit')
            stack.extend(item)
        elif type(item) is str:
            _string(item)
    if type(value) is not dict:
        _fail('expected JSON object')
    return value


def _scope(value: dict, program_id: str) -> str:
    _keys(value, _SCOPE_KEYS)
    _string(value['program_id'], identifier=True)
    if value['program_id'] != program_id:
        _fail('Scope program identity mismatch')
    _version(value['semantics_version'], 2)
    entries = 0
    for field in ('in_scope', 'out_of_scope', 'allowed_types', 'restrictions',
                  'testing_limitations'):
        items = value[field]
        if type(items) is not list:
            _fail('expected Scope array')
        entries += len(items)
    if entries > MAX_ENTRIES:
        _fail('total Scope entries exceed limit')
    for asset in value['in_scope'] + value['out_of_scope']:
        _keys(asset, _ASSET_KEYS, _ASSET_OPTIONAL_KEYS)
        _string(asset['value'], nonempty=True)
        _string(asset['description'])
        _string(asset['authoritative_value'])
        if 'is_url_base' in asset and not isinstance(asset['is_url_base'], bool):
            _fail('asset is_url_base must be boolean')
        _enum(asset['asset_type'], _ASSET_TYPES)
    for value_type in value['allowed_types']:
        _enum(value_type, _ASSET_TYPES)
    for restriction in value['restrictions']:
        _enum(restriction, _RESTRICTIONS)
    for limitation in value['testing_limitations']:
        _string(limitation)
    for field in ('notes', 'source'):
        _string(value[field])
    if value['last_validated'] is not None:
        _timestamp(value['last_validated'])
    material = _canonical(value)
    if len(material) > MAX_SCOPE_BYTES:
        _fail('canonical Scope exceeds limit')
    identity = {key: item for key, item in value.items()
                if key not in _NON_IDENTITY_SCOPE_KEYS}
    return _sha(_canonical(identity))


def _expectations(program_id, platform, snapshot_id, fingerprint) -> None:
    _string(program_id, identifier=True)
    _enum(platform, _PLATFORMS)
    _digest(snapshot_id)
    _digest(fingerprint)


@dataclass(frozen=True, slots=True)
class ProgramScopeSnapshot:
    """Validated immutable record. Direct construction takes full envelope bytes.

    ``payload_json`` retains exactly the input bytes. ``to_dict`` and ``to_scope``
    return detached data. Capture canonicalizes JSON layout, never Scope values.
    Origin kind/record ID are opaque provenance labels, not ranked authorities.
    """
    payload_json: bytes

    def __post_init__(self):
        data = _parse(self.payload_json)
        _keys(data, _SNAPSHOT_KEYS)
        _version(data['snapshot_version'], SNAPSHOT_VERSION)
        _expectations(data['program_id'], data['platform'], data['snapshot_id'],
                      data['scope_fingerprint'])
        _keys(data['origin'], {'kind', 'record_id'})
        _string(data['origin']['kind'], identifier=True)
        _string(data['origin']['record_id'], identifier=True)
        if data['policy_version'] != POLICY_VERSION:
            _fail('unsupported policy version')
        if _scope(data['scope'], data['program_id']) != data['scope_fingerprint']:
            _fail('Scope fingerprint mismatch')
        snapshot_id = data.pop('snapshot_id')
        if _sha(_canonical(data)) != snapshot_id:
            _fail('snapshot identity mismatch')
        if len(_canonical(self.to_dict())) > MAX_FILE_BYTES:
            _fail('canonical snapshot exceeds limit')

    @classmethod
    def capture(cls, *, program_id: str, platform: str, scope_json: bytes,
                expected_scope_fingerprint: str, origin_kind: str,
                origin_record_id: str) -> ProgramScopeSnapshot:
        """Capture bytes only, requiring an independently expected Scope digest."""
        _string(program_id, identifier=True)
        _enum(platform, _PLATFORMS)
        _digest(expected_scope_fingerprint)
        scope = _parse(scope_json, MAX_SCOPE_BYTES)
        if _scope(scope, program_id) != expected_scope_fingerprint:
            _fail('designated Scope fingerprint mismatch')
        data = {
            'snapshot_version': SNAPSHOT_VERSION,
            'policy_version': POLICY_VERSION,
            'program_id': program_id, 'platform': platform, 'scope': scope,
            'scope_fingerprint': expected_scope_fingerprint,
            'origin': {'kind': origin_kind, 'record_id': origin_record_id},
        }
        # Validate origin before serializing arbitrary caller objects.
        _string(origin_kind, identifier=True)
        _string(origin_record_id, identifier=True)
        data['snapshot_id'] = _sha(_canonical(data))
        return cls(_canonical(data))

    def to_dict(self) -> dict:
        return json.loads(self.payload_json)

    def to_scope(self) -> Scope:
        """Detached compatibility model; mutating it cannot change this record."""
        return Scope.from_dict(self.to_dict()['scope'])

    @property
    def snapshot_id(self) -> str:
        return self.to_dict()['snapshot_id']

    @property
    def program_id(self) -> str:
        return self.to_dict()['program_id']

    @property
    def platform(self) -> str:
        return self.to_dict()['platform']

    @property
    def scope_fingerprint(self) -> str:
        return self.to_dict()['scope_fingerprint']

    @property
    def scope_json(self) -> bytes:
        return _canonical(self.to_dict()['scope'])

    @property
    def origin_kind(self) -> str:
        return self.to_dict()['origin']['kind']

    @property
    def origin_record_id(self) -> str:
        return self.to_dict()['origin']['record_id']


@dataclass(frozen=True, slots=True)
class OperationBinding:
    """Validated immutable designation; no source references or fallback fields."""
    payload_json: bytes

    def __post_init__(self):
        data = _parse(self.payload_json)
        _keys(data, _BINDING_KEYS)
        _version(data['binding_version'], BINDING_VERSION)
        _string(data['operation_id'], identifier=True)
        _expectations(data['expected_program_id'], data['expected_platform'],
                      data['expected_snapshot_id'], data['expected_scope_fingerprint'])
        if data['policy_version'] != POLICY_VERSION:
            _fail('unsupported policy version')

    @classmethod
    def designate(cls, *, operation_id: str, expected_program_id: str,
                  expected_platform: str, expected_snapshot_id: str,
                  expected_scope_fingerprint: str) -> OperationBinding:
        _string(operation_id, identifier=True)
        _expectations(expected_program_id, expected_platform, expected_snapshot_id,
                      expected_scope_fingerprint)
        return cls(_canonical({
            'binding_version': BINDING_VERSION, 'policy_version': POLICY_VERSION,
            'operation_id': operation_id,
            'expected_program_id': expected_program_id,
            'expected_platform': expected_platform,
            'expected_snapshot_id': expected_snapshot_id,
            'expected_scope_fingerprint': expected_scope_fingerprint,
        }))

    def to_dict(self) -> dict:
        return json.loads(self.payload_json)

    @property
    def operation_id(self) -> str:
        return self.to_dict()['operation_id']

    @property
    def expected_program_id(self) -> str:
        return self.to_dict()['expected_program_id']

    @property
    def expected_platform(self) -> str:
        return self.to_dict()['expected_platform']

    @property
    def expected_snapshot_id(self) -> str:
        return self.to_dict()['expected_snapshot_id']

    @property
    def expected_scope_fingerprint(self) -> str:
        return self.to_dict()['expected_scope_fingerprint']


def _read(path: Path, record_type):
    fd = None
    try:
        # NONBLOCK avoids blocking on a substituted FIFO before regular-file check.
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SnapshotCorruptError('retained record is not a regular file')
        with os.fdopen(fd, 'rb') as stream:
            fd = None  # stream owns descriptor, including error cleanup
            payload = stream.read(MAX_FILE_BYTES + 1)
        return record_type(payload)
    except FileNotFoundError:
        raise SnapshotMissingError('designated retained record is missing') from None
    except SnapshotValidationError:
        raise SnapshotCorruptError('retained record validation failed') from None
    except OSError:
        raise SnapshotStorageError('retained record read failed') from None
    finally:
        if fd is not None:
            os.close(fd)


def _publish(path: Path, record) -> None:
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)  # explicit writes only
        fd, temporary = tempfile.mkstemp(prefix='.snapshot-', suffix='.tmp', dir=path.parent)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(record.payload_json)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)  # atomic create-if-absent; NEVER replace
        except FileExistsError:
            try:
                existing = _read(path, type(record))
            except SnapshotValidationError:
                raise SnapshotCorruptError(
                    'existing destination is not a valid record') from None
            if existing.to_dict() != record.to_dict():
                raise SnapshotConflictError('immutable destination conflicts')
    except (OSError, NotImplementedError):
        raise SnapshotStorageError('atomic publication unavailable or failed') from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)  # only this writer's unique temporary file
            except OSError:
                raise SnapshotStorageError('own temporary file cleanup failed') from None


class SnapshotStore:
    """One explicit snapshot plus one immutable binding per resolved operation.

    Constructor and reads never create directories. All expectations are required;
    callers must not select a snapshot by whichever source happens to be present.
    An interrupted publish can leave an unbound snapshot, never a switched pin.
    """

    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)

    def _snapshot_path(self, snapshot_id: str) -> Path:
        _digest(snapshot_id)
        return self.base_dir / 'snapshots' / (_sha(snapshot_id.encode('utf-8')) + '.json')

    def _binding_path(self, operation_id: str) -> Path:
        _string(operation_id, identifier=True)
        return self.base_dir / 'operations' / (_sha(operation_id.encode('utf-8')) + '.json')

    def publish_snapshot(self, snapshot: ProgramScopeSnapshot) -> ProgramScopeSnapshot:
        if type(snapshot) is not ProgramScopeSnapshot:
            _fail('expected validated snapshot record')
        # Revalidate at persistence boundary, including direct constructor inputs.
        snapshot = ProgramScopeSnapshot(snapshot.payload_json)
        _publish(self._snapshot_path(snapshot.snapshot_id), snapshot)
        return snapshot

    def load_snapshot(self, snapshot_id: str) -> ProgramScopeSnapshot:
        snapshot = _read(self._snapshot_path(snapshot_id), ProgramScopeSnapshot)
        if snapshot.snapshot_id != snapshot_id:
            raise SnapshotCorruptError('snapshot key does not match retained identity')
        return snapshot

    def _check_snapshot(self, binding: OperationBinding) -> ProgramScopeSnapshot:
        snapshot = self.load_snapshot(binding.expected_snapshot_id)
        if (snapshot.program_id != binding.expected_program_id
                or snapshot.platform != binding.expected_platform
                or snapshot.scope_fingerprint != binding.expected_scope_fingerprint):
            raise SnapshotConflictError('snapshot does not match explicit designation')
        return snapshot

    def bind_operation(self, operation_id: str, *, expected_program_id: str,
                       expected_platform: str, expected_snapshot_id: str,
                       expected_scope_fingerprint: str) -> OperationBinding:
        binding = OperationBinding.designate(
            operation_id=operation_id, expected_program_id=expected_program_id,
            expected_platform=expected_platform, expected_snapshot_id=expected_snapshot_id,
            expected_scope_fingerprint=expected_scope_fingerprint)
        self._check_snapshot(binding)  # never bind an absent/corrupt snapshot
        _publish(self._binding_path(operation_id), binding)
        return binding

    def resolve_operation(self, operation_id: str, *, expected_program_id: str,
                          expected_platform: str, expected_snapshot_id: str,
                          expected_scope_fingerprint: str) -> ProgramScopeSnapshot:
        """Read the designated pin and snapshot only; never write or recapture."""
        expected = OperationBinding.designate(
            operation_id=operation_id, expected_program_id=expected_program_id,
            expected_platform=expected_platform, expected_snapshot_id=expected_snapshot_id,
            expected_scope_fingerprint=expected_scope_fingerprint)
        binding = _read(self._binding_path(operation_id), OperationBinding)
        if binding.operation_id != operation_id:
            raise SnapshotCorruptError('operation key does not match retained identity')
        if binding.to_dict() != expected.to_dict():
            raise SnapshotConflictError('operation pin conflicts with explicit designation')
        return self._check_snapshot(binding)
