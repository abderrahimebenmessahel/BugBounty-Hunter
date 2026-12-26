"""Offline normalization of persisted HackerOne scope records."""
from __future__ import annotations

from dataclasses import replace

from ingestion.hackerone_scope_adapter import normalize_hackerone_scope_asset
from models.program import Program
from models.scope import Scope, ScopeAsset, SCOPE_SEMANTICS_WILDCARD_V2


def migrate_hackerone_scope(program: Program) -> Program:
    """Rebuild scope values from their persisted authoritative representation.

    Only safe root URL assets become hostnames.  URL assets with path, port,
    query, or fragment remain non-normalized and therefore cannot broaden into
    hostname authorization under v2 semantics.
    """
    if not isinstance(program, Program) or program.scope is None:
        raise ValueError("program with scope is required")

    def asset(source: ScopeAsset) -> ScopeAsset:
        original = source.authoritative_value or source.value
        value, authoritative = normalize_hackerone_scope_asset(original, source.asset_type)
        return ScopeAsset(value=value, asset_type=source.asset_type,
                          description=source.description,
                          authoritative_value=authoritative or source.authoritative_value,
                          is_url_base=source.is_url_base)

    scope = program.scope
    migrated = Scope(program_id=program.program_id,
                     in_scope=[asset(item) for item in scope.in_scope],
                     out_of_scope=[asset(item) for item in scope.out_of_scope],
                     allowed_types=scope.allowed_types,
                     restrictions=scope.restrictions,
                     testing_limitations=list(scope.testing_limitations),
                     notes=scope.notes, source=scope.source,
                     last_validated=scope.last_validated,
                     semantics_version=SCOPE_SEMANTICS_WILDCARD_V2)
    return replace(program, scope=migrated)
