"""Shared test mock-data factories for BugBounty-Hunter tests.

All data is synthetic/local. No network access.
Provides deterministic factory functions for creating test Program, Scope,
and related objects used across multiple test files.
"""

from models.program import Program, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction


def make_scope(
    program_id: str = "scope-1",
    in_scope_assets: list[ScopeAsset] | None = None,
    out_of_scope_assets: list[ScopeAsset] | None = None,
    restrictions: list[ScopeRestriction] | None = None,
    source: str = "local mock data",
) -> Scope:
    """Create a Scope for testing."""
    return Scope(
        program_id=program_id,
        in_scope=in_scope_assets or [],
        out_of_scope=out_of_scope_assets or [],
        restrictions=restrictions or [],
        source=source,
    )


def make_program(
    program_id: str = "prog-1",
    *,
    name: str | None = None,
    status: ProgramStatus = ProgramStatus.ACTIVE,
    has_bounty: bool = True,
    min_reward: float | None = 100.0,
    max_reward: float | None = 5000.0,
    currency: str = "USD",
    url: str = "",
    last_reviewed: str | None = None,
    notes: str = "",
    scope: Scope | None = None,
    scope_assets: list[ScopeAsset] | None = None,
    scope_out_of_scope: list[ScopeAsset] | None = None,
    scope_restrictions: list[ScopeRestriction] | None = None,
    restrictions: list[str] | None = None,
    reward_info: RewardInfo | None = None,
) -> Program:
    """Create a Program for testing with flexible overrides."""
    if name is None:
        name = f"Program {program_id}"
    
    if reward_info is None:
        reward_info = RewardInfo(
            min_reward=min_reward,
            max_reward=max_reward,
            has_bounty=has_bounty,
            currency=currency,
        )
    
    if scope is None and scope_assets is not None:
        scope = Scope(
            program_id=program_id,
            in_scope=scope_assets,
            out_of_scope=scope_out_of_scope or [],
            restrictions=scope_restrictions or [],
            source="local mock data",
        )
    
    return Program(
        program_id=program_id,
        name=name,
        status=status,
        reward=reward_info,
        url=url,
        last_reviewed=last_reviewed,
        notes=notes,
        scope=scope,
        restrictions=restrictions or [],
    )


def make_basic_program(program_id: str = "test-1") -> Program:
    """Create a basic program with standard test defaults."""
    return make_program(
        program_id=program_id,
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        min_reward=50.0,
        max_reward=2000.0,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        restrictions=["No automated testing"],
    )


def make_minimal_program(program_id: str = "minimal-1") -> Program:
    """Create a minimal program with only required fields."""
    return Program(
        program_id=program_id,
        name=f"Program {program_id}",
    )


def make_bounty_program(program_id: str = "bounty-1") -> Program:
    """Create a program with bounty offerings."""
    return make_program(
        program_id=program_id,
        has_bounty=True,
        min_reward=100.0,
        max_reward=5000.0,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
    )


def make_no_bounty_program(program_id: str = "no-bounty-1") -> Program:
    """Create a program without bounty offerings."""
    return make_program(
        program_id=program_id,
        has_bounty=False,
        min_reward=None,
        max_reward=None,
    )


def make_active_program(program_id: str = "active-1") -> Program:
    """Create an active program."""
    return make_program(
        program_id=program_id,
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
    )


def make_paused_program(program_id: str = "paused-1") -> Program:
    """Create a paused program."""
    return make_program(
        program_id=program_id,
        status=ProgramStatus.PAUSED,
        has_bounty=True,
    )


def make_web_scope_program(program_id: str = "web-1") -> Program:
    """Create a program with web/scope assets (domains/subdomains)."""
    return make_program(
        program_id=program_id,
        scope_assets=[
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("www.example.com", AssetType.SUBDOMAIN),
        ],
    )


def make_api_scope_program(program_id: str = "api-1") -> Program:
    """Create a program with API scope assets."""
    return make_program(
        program_id=program_id,
        scope_assets=[ScopeAsset("api.example.com", AssetType.API_ENDPOINT)],
    )


# Pre-built commonly used scopes for convenience
WEB_SCOPE_ASSETS = [
    ScopeAsset("example.com", AssetType.DOMAIN),
    ScopeAsset("www.example.com", AssetType.SUBDOMAIN),
]

API_SCOPE_ASSETS = [
    ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
    ScopeAsset("mobile.api.example.com", AssetType.API_ENDPOINT),
]

IP_SCOPE_ASSETS = [
    ScopeAsset("192.168.1.1", AssetType.IP),
    ScopeAsset("10.0.0.0/8", AssetType.IP_RANGE),
]

EMPTY_SCOPE = Scope(
    program_id="empty",
    in_scope=[],
    out_of_scope=[],
    source="local mock data",
)

BASIC_WEB_SCOPE = Scope(
    program_id="basic-web",
    in_scope=WEB_SCOPE_ASSETS,
    out_of_scope=[],
    source="local mock data",
)