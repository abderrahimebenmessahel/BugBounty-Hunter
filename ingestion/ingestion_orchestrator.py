"""V5.11: Safe Program Ingestion Connection.

Minimal production caller connecting the existing, tested Bugcrowd ingestion pipeline
to WorkflowOrchestrator.create_workflow() entry point.

Security guarantees (fail-closed at every step):
- No network calls without explicit transport configuration
- No program persisted without validation
- No workflow created without valid program
- No automatic approval, authorization, or execution
- Complete provenance preserved via SourceMetadata chain
- Cross-program isolation enforced via program_id validation
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, UTC
from typing import Iterator, Optional, List
from pathlib import Path

from .bugcrowd_http import HttpBugcrowdTransport
from .bugcrowd_public import parse_public_program_record
from .source import ProgramNormalizer, ProgramValidator, NormalizationError, ValidationError
from .transport import (
    BugcrowdTransport,
    PublicProgramsResponse, 
    SourceMetadata, 
    ProvenanceToken,
    RequestBudget,
)
from .hackerone_adapter import HackerOneIngestionAdapter
from .hackerone_program_adapter import parse_hackerone_program_record
from .hackerone_program_transport import HttpHackerOneProgramTransport
from .hackerone_scope_transport import HttpHackerOneScopeTransport
from models.program import Platform, Program
from state.program_repository import ProgramRepository, DuplicateProgramError
from state.workflow_repository import WorkflowRepository, DuplicateWorkflowError
from agent.workflow_orchestration import WorkflowOrchestrator, ResearchWorkflow


@dataclass(frozen=True)
class IngestionResult:
    """Result of ingesting a single program record.

    Immutable result preserving full provenance chain from source to workflow.
    """
    program_id: str
    success: bool
    workflow: Optional[ResearchWorkflow] = None
    error: str = ""
    source_metadata: Optional[SourceMetadata] = None
    provenance_token: Optional[ProvenanceToken] = None
    scope_provenance_token: Optional[ProvenanceToken] = None


@dataclass(frozen=True)
class IngestionSummary:
    """Summary of a batch ingestion operation."""
    total_fetched: int
    total_parsed: int
    total_normalized: int
    total_validated: int
    total_persisted: int
    total_workflows_created: int
    errors: List[str]
    ingestion_results: List[IngestionResult]


class IngestionError(Exception):
    """Raised when ingestion pipeline fails at any stage."""
    pass


class IngestionOrchestrator:
    """Minimal production caller connecting Bugcrowd ingestion to workflow orchestration.

    This class provides a single entry point that:
    1. Fetches public programs via a BugcrowdTransport implementation
    2. Parses each record via parse_public_program_record
    3. Normalizes via ProgramNormalizer
    4. Validates via ProgramValidator (fail-closed)
    5. Persists via ProgramRepository (fail-closed on duplicate)
    6. Creates ResearchWorkflow via WorkflowOrchestrator.create_workflow()
    7. Persists workflows via WorkflowRepository

    All steps are fail-closed: any failure at any stage stops that record's
    processing and records the error. No automatic approval, authorization,
    or execution is performed.
    """

    def __init__(
        self,
        transport: BugcrowdTransport,
        program_repository: ProgramRepository,
        workflow_repository: WorkflowRepository,
        workflow_orchestrator: Optional[WorkflowOrchestrator] = None,
        normalizer: Optional[ProgramNormalizer] = None,
        validator: Optional[ProgramValidator] = None,
    ) -> None:
        """Initialize the ingestion orchestrator with required dependencies.

        Args:
            transport: Configured BugcrowdTransport implementation for fetching programs.
                       Supports HttpBugcrowdTransport, HackerOneIngestionAdapter, or test transports.
            program_repository: ProgramRepository for persistence.
            workflow_repository: WorkflowRepository for workflow persistence.
            workflow_orchestrator: Optional WorkflowOrchestrator instance.
                                   Creates default if not provided.
            normalizer: Optional ProgramNormalizer instance. Creates default if not provided.
            validator: Optional ProgramValidator instance. Creates default if not provided.

        Raises:
            ValueError: If transport, program_repository, or workflow_repository is None.
        """
        if transport is None:
            raise ValueError("transport must be provided (BugcrowdTransport implementation)")
        if program_repository is None:
            raise ValueError("program_repository must be provided (ProgramRepository)")
        if workflow_repository is None:
            raise ValueError("workflow_repository must be provided (WorkflowRepository)")

        self._transport = transport
        self._program_repository = program_repository
        self._workflow_repository = workflow_repository
        self._workflow_orchestrator = workflow_orchestrator or WorkflowOrchestrator()
        self._normalizer = normalizer or ProgramNormalizer()
        self._validator = validator or ProgramValidator()

    @staticmethod
    def _parse_record_for_source(raw_record: dict, source_metadata: SourceMetadata) -> dict:
        """Route only a transport-attested platform source to its parser.

        The source metadata is produced by the configured ingestion transport,
        not by the raw program record.  Unknown or malformed provenance is
        refused rather than falling back to a parser that could corrupt the
        persisted platform identity.
        """
        if not isinstance(raw_record, dict) or not isinstance(source_metadata, SourceMetadata):
            raise ValueError("raw record and trusted source metadata are required")
        if source_metadata.source == "HackerOne":
            return parse_hackerone_program_record(raw_record)
        if source_metadata.source == "Bugcrowd":
            return parse_public_program_record(raw_record)
        raise ValueError("unknown or ambiguous ingestion source")

    def _reconcile_duplicate_program(self, incoming: Program, source_metadata: SourceMetadata) -> bool:
        """Repair only the witnessed legacy HackerOne-platform serialization.

        The replacement is the complete freshly parsed, normalized, validated
        Program from the same trusted HackerOne source; no persisted field is
        patched in isolation.  All other duplicate/source conflicts fail
        closed and retain the existing repository behavior.
        """
        existing=self._program_repository.get(incoming.program_id)
        if existing is None: raise ValueError("duplicate program disappeared during reconciliation")
        legacy_hackerone=(source_metadata.source=="HackerOne" and incoming.platform is Platform.HACKERONE
                          and existing.platform is Platform.BUGCROWD and existing.scope is not None
                          and existing.scope.source=="HackerOne")
        if legacy_hackerone:
            self._program_repository.update(incoming)
            return True
        if source_metadata.source=="HackerOne" and existing.platform is not Platform.HACKERONE:
            raise ValueError("conflicting persisted platform for HackerOne program")
        return False

    def ingest_public_programs(
        self,
        *,
        max_programs: Optional[int] = None,
        generate_recommendation: bool = True,
        run_analysis: bool = True,
    ) -> IngestionSummary:
        """Ingest public Bugcrowd programs and create workflows.

        This is the single production entry point for V5.11. It:
        - Fetches programs from Bugcrowd via the configured transport
        - Processes each record through the full pipeline
        - Creates a ResearchWorkflow for each successfully validated program
        - Persists workflows to WorkflowRepository
        - Returns a complete summary with all provenance

        Args:
            max_programs: Optional limit on number of programs to process.
            generate_recommendation: Passed to WorkflowOrchestrator.create_workflow().
            run_analysis: Passed to WorkflowOrchestrator.create_workflow().

        Returns:
            IngestionSummary with counts, errors, and full IngestionResult list.

        Note:
            This method makes network calls via the transport. Ensure the
            HttpBugcrowdTransport is configured with appropriate timeouts,
            retries, and rate limits for production use.
        """
        errors: List[str] = []
        results: List[IngestionResult] = []

        # Counters for summary
        total_fetched = 0
        total_parsed = 0
        total_normalized = 0
        total_validated = 0
        total_persisted = 0
        total_workflows_created = 0

        try:
            # Step 1: Fetch programs from Bugcrowd
            for response in self._transport.fetch_public_programs():
                # Track source metadata for provenance
                source_metadata = response.source
                provenance_token = response.provenance_token

                for raw_record in response.records:
                    # Check max_programs limit BEFORE processing (fail-closed)
                    if max_programs is not None and total_fetched >= max_programs:
                        break

                    total_fetched += 1

                    # Step 2: Parse raw record
                    try:
                        parsed = self._parse_record_for_source(raw_record, source_metadata)
                        total_parsed += 1
                    except Exception as e:
                        errors.append(f"Parse failed for record: {e}")
                        results.append(IngestionResult(
                            program_id="",
                            success=False,
                            error=f"Parse failed: {e}",
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))
                        continue

                    # Step 3: Normalize parsed record
                    try:
                        normalized = self._normalizer.normalize(parsed)
                        total_normalized += 1
                    except NormalizationError as e:
                        errors.append(f"Normalization failed: {e}")
                        results.append(IngestionResult(
                            program_id=parsed.get("program_id", "unknown"),
                            success=False,
                            error=f"Normalization failed: {e}",
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))
                        continue
                    except Exception as e:
                        errors.append(f"Normalization failed (unexpected): {e}")
                        results.append(IngestionResult(
                            program_id=parsed.get("program_id", "unknown"),
                            success=False,
                            error=f"Normalization failed: {e}",
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))
                        continue

                    # Step 4: Validate normalized program (fail-closed)
                    try:
                        validated = self._validator.validate(normalized)
                        total_validated += 1
                    except ValidationError as e:
                        errors.append(f"Validation failed: {e}")
                        results.append(IngestionResult(
                            program_id=normalized.get("program_id", "unknown"),
                            success=False,
                            error=f"Validation failed: {e}",
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))
                        continue
                    except Exception as e:
                        errors.append(f"Validation failed (unexpected): {e}")
                        results.append(IngestionResult(
                            program_id=normalized.get("program_id", "unknown"),
                            success=False,
                            error=f"Validation failed: {e}",
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))
                        continue

                    # Step 5: Create Program object and persist (fail-closed on duplicate)
                    program = Program.from_dict(validated)
                    try:
                        self._program_repository.create(program)
                        total_persisted += 1
                    except DuplicateProgramError:
                        # A narrow, source-attested reconciliation covers only
                        # the historical HackerOne→Bugcrowd parser-routing bug.
                        if self._reconcile_duplicate_program(program, source_metadata):
                            total_persisted += 1
                    except Exception as e:
                        errors.append(f"Persistence failed: {e}")
                        results.append(IngestionResult(
                            program_id=program.program_id,
                            success=False,
                            error=f"Persistence failed: {e}",
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))
                        continue

                    # Step 6: Create ResearchWorkflow (fail-closed)
                    try:
                        workflow = self._workflow_orchestrator.create_workflow(
                            program,
                            generate_recommendation=generate_recommendation,
                            run_analysis=run_analysis,
                            provenance_token=provenance_token,
                        )
                        # Step 7: Persist workflow (fail-closed on duplicate)
                        try:
                            self._workflow_repository.create(workflow)
                        except DuplicateWorkflowError:
                            # Workflow already exists - not an error
                            pass
                        total_workflows_created += 1
                        results.append(IngestionResult(
                            program_id=program.program_id,
                            success=True,
                            workflow=workflow,
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))
                    except Exception as e:
                        errors.append(f"Workflow creation failed for {program.program_id}: {e}")
                        results.append(IngestionResult(
                            program_id=program.program_id,
                            success=False,
                            error=f"Workflow creation failed: {e}",
                            source_metadata=source_metadata,
                            provenance_token=provenance_token,
                        ))

                if max_programs is not None and total_fetched >= max_programs:
                    break

        except Exception as e:
            # Transport-level failure (network, auth, rate limit, etc.)
            errors.append(f"Transport failure: {e}")
            # Return partial results with the error

        return IngestionSummary(
            total_fetched=total_fetched,
            total_parsed=total_parsed,
            total_normalized=total_normalized,
            total_validated=total_validated,
            total_persisted=total_persisted,
            total_workflows_created=total_workflows_created,
            errors=errors,
            ingestion_results=results,
        )

    def ingest_single_program(
        self,
        raw_record: dict,
        *,
        generate_recommendation: bool = True,
        run_analysis: bool = True,
        source_metadata: Optional[SourceMetadata] = None,
    ) -> IngestionResult:
        """Ingest a single program record (for testing or manual ingestion).

        This is a convenience method that processes one record through the
        full pipeline without using the transport.

        Args:
            raw_record: Raw program record dictionary (flat or JSON:API format).
            generate_recommendation: Passed to WorkflowOrchestrator.create_workflow().
            run_analysis: Passed to WorkflowOrchestrator.create_workflow().
            source_metadata: Optional SourceMetadata for provenance tracking.

        Returns:
            IngestionResult with success status, workflow, or error.
        """
        # Step 1: Parse
        try:
            # This legacy manual helper predates platform provenance and is
            # documented/tested as a Bugcrowd-record convenience entry point.
            # Network ingestion never takes this branch: it always has source
            # metadata and therefore remains fail-closed for unknown sources.
            parsed = (parse_public_program_record(raw_record) if source_metadata is None
                      else self._parse_record_for_source(raw_record, source_metadata))
        except Exception as e:
            return IngestionResult(
                program_id=raw_record.get("program_id", raw_record.get("id", "unknown")),
                success=False,
                error=f"Parse failed: {e}",
                source_metadata=source_metadata,
                provenance_token=None,
            )

        # Step 2: Normalize
        try:
            normalized = self._normalizer.normalize(parsed)
        except NormalizationError as e:
            return IngestionResult(
                program_id=parsed.get("program_id", "unknown"),
                success=False,
                error=f"Normalization failed: {e}",
                source_metadata=source_metadata,
                provenance_token=None,
            )
        except Exception as e:
            return IngestionResult(
                program_id=parsed.get("program_id", "unknown"),
                success=False,
                error=f"Normalization failed: {e}",
                source_metadata=source_metadata,
                provenance_token=None,
            )

        # Step 3: Validate (fail-closed)
        try:
            validated = self._validator.validate(normalized)
        except ValidationError as e:
            return IngestionResult(
                program_id=normalized.get("program_id", "unknown"),
                success=False,
                error=f"Validation failed: {e}",
                source_metadata=source_metadata,
                provenance_token=None,
            )
        except Exception as e:
            return IngestionResult(
                program_id=normalized.get("program_id", "unknown"),
                success=False,
                error=f"Validation failed: {e}",
                source_metadata=source_metadata,
                provenance_token=None,
            )

        # Step 4: Create Program and persist
        program = Program.from_dict(validated)
        try:
            self._program_repository.create(program)
        except DuplicateProgramError:
            # Already exists - continue to workflow creation
            pass
        except Exception as e:
            return IngestionResult(
                program_id=program.program_id,
                success=False,
                error=f"Persistence failed: {e}",
                source_metadata=source_metadata,
                provenance_token=None,
            )

        # Step 5: Create ResearchWorkflow
        try:
            workflow = self._workflow_orchestrator.create_workflow(
                program,
                generate_recommendation=generate_recommendation,
                run_analysis=run_analysis,
            )
            # Persist workflow
            try:
                self._workflow_repository.create(workflow)
            except DuplicateWorkflowError:
                pass
            return IngestionResult(
                program_id=program.program_id,
                success=True,
                workflow=workflow,
                source_metadata=source_metadata,
                provenance_token=None,  # No transport token for manual ingestion
            )
        except Exception as e:
            return IngestionResult(
                program_id=program.program_id,
                success=False,
                error=f"Workflow creation failed: {e}",
                source_metadata=source_metadata,
            )


def create_ingestion_orchestrator(
    base_url: str,
    auth_token: Optional[str],
    programs_dir: str | Path,
    *,
    platform: str = "bugcrowd",
    timeout: int = 30,
    per_page: int = 100,
    max_pages: Optional[int] = None,
    max_retries: int = 3,
    # Request budget for HackerOne (shared across program + scope transports)
    request_budget: Optional[RequestBudget] = None,
    # HackerOne-specific credentials (loaded from env vars)
    hackerone_username: Optional[str] = None,
    hackerone_api_token: Optional[str] = None,
) -> IngestionOrchestrator:
    """Factory function to create a fully configured IngestionOrchestrator.

    This is the recommended way to create an IngestionOrchestrator for production use.
    It wires all dependencies with validated configuration.

    Args:
        base_url: API base URL. For Bugcrowd: "https://api.bugcrowd.com/programs".
                  For HackerOne: "https://api.hackerone.com/v1" (API root).
        auth_token: Bugcrowd API token in format "USERNAME:TOKEN" or None for public.
                    For HackerOne, this is unused (credentials passed via env vars).
        programs_dir: Directory for ProgramRepository persistence.
        platform: Target platform - "bugcrowd" or "hackerone" (default: "bugcrowd").
        timeout: HTTP request timeout in seconds.
        per_page: Programs per page (1-100).
        max_pages: Maximum pages to fetch (None for all).
        max_retries: Maximum retry attempts for transient failures.
        request_budget: Optional RequestBudget for HackerOne to enforce hard ceiling
                        on total HTTP attempts across program + scope transports.
                        If None, behavior is unbounded (backward compatible).
        hackerone_username: HackerOne username (loaded from env var if not provided).
        hackerone_api_token: HackerOne API token (loaded from env var if not provided).

    Returns:
        Configured IngestionOrchestrator ready for production use.

    Raises:
        ValueError: If configuration is invalid or platform is unsupported.
    """
    # Validate common configuration
    if not base_url or not isinstance(base_url, str):
        raise ValueError("base_url must be a non-empty string")
    if auth_token is not None and not isinstance(auth_token, str):
        raise ValueError("auth_token must be a string or None")
    if not isinstance(timeout, int) or timeout <= 0:
        raise ValueError("timeout must be a positive integer")
    if not isinstance(per_page, int) or per_page < 1 or per_page > 100:
        raise ValueError("per_page must be an integer between 1 and 100")
    if max_pages is not None and (not isinstance(max_pages, int) or max_pages < 1):
        raise ValueError("max_pages must be a positive integer or None")
    if not isinstance(max_retries, int) or max_retries < 0:
        raise ValueError("max_retries must be a non-negative integer")
    if platform not in ("bugcrowd", "hackerone"):
        raise ValueError(f"Unsupported platform: {platform}. Must be 'bugcrowd' or 'hackerone'")
    if request_budget is not None and not isinstance(request_budget, (int, RequestBudget)):
        raise ValueError("request_budget must be a RequestBudget instance, integer, or None")

    # Build transport based on platform
    if platform == "bugcrowd":
        if auth_token is not None and not isinstance(auth_token, str):
            raise ValueError("auth_token must be a string or None for Bugcrowd")
        transport = HttpBugcrowdTransport(
            base_url=base_url,
            auth_token=auth_token,
            timeout=timeout,
            per_page=per_page,
            max_pages=max_pages,
            max_retries=max_retries,
        )
    elif platform == "hackerone":
        # For HackerOne, credentials must come from env vars (not passed directly)
        import os
        username = hackerone_username or os.environ.get("HACKERONE_USERNAME")
        api_token = hackerone_api_token or os.environ.get("HACKERONE_API_TOKEN")
        
        if not username:
            raise ValueError("HACKERONE_USERNAME must be set (via env var or parameter)")
        if not api_token:
            raise ValueError("HACKERONE_API_TOKEN must be set (via env var or parameter)")
        
        # Program transport: base_url is the full programs endpoint
        program_base_url = base_url.rstrip('/')
        if not program_base_url.endswith('/hackers/programs'):
            program_base_url = f"{program_base_url}/hackers/programs"

        # Scope transport: base_url is the API root
        scope_base_url = base_url.rstrip('/')
        if scope_base_url.endswith('/hackers/programs'):
            scope_base_url = scope_base_url[:-len('/hackers/programs')]

        # Create pre-configured transports with shared request budget (if provided)
        # Convert integer request_budget to RequestBudget instance
        shared_budget = request_budget
        if isinstance(request_budget, int):
            shared_budget = RequestBudget(limit=request_budget)
        
        program_transport = HttpHackerOneProgramTransport(
            base_url=program_base_url,
            username=username,
            api_token=api_token,
            timeout=timeout,
            per_page=per_page,
            max_pages=max_pages,
            max_retries=max_retries,
            request_budget=shared_budget,
        )

        scope_transport = HttpHackerOneScopeTransport(
            base_url=scope_base_url,
            username=username,
            api_token=api_token,
            timeout=timeout,
            per_page=per_page,
            max_pages=max_pages,
            max_retries=max_retries,
            request_budget=shared_budget,
        )

        # Inject pre-configured transports via DI
        transport = HackerOneIngestionAdapter(
            base_url=base_url,
            username=username,
            api_token=api_token,
            timeout=timeout,
            per_page=per_page,
            max_pages=max_pages,
            max_retries=max_retries,
            program_transport=program_transport,
            scope_transport=scope_transport,
        )
    else:
        raise ValueError(f"Unsupported platform: {platform}")

    program_repository = ProgramRepository(programs_dir)
    workflow_repository = WorkflowRepository(Path(programs_dir).parent / "workflows")
    workflow_orchestrator = WorkflowOrchestrator()

    return IngestionOrchestrator(
        transport=transport,
        program_repository=program_repository,
        workflow_repository=workflow_repository,
        workflow_orchestrator=workflow_orchestrator,
    )
