"""Ingest command for BugBounty-Hunter CLI.

Production command to fetch Bugcrowd/HackerOne programs and create workflows.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Optional

from bugbounty.cli.utils import (
    load_settings,
    get_workflows_dir,
    load_workflow_repo,
    print_json,
    print_error_and_exit,
    format_workflow_table,
)


def cmd_ingest(args: argparse.Namespace) -> int:
    """Ingest Bugcrowd/HackerOne programs and create workflows."""
    try:
        config_path = getattr(args, 'config', None)
        settings = load_settings(config_path)
        
        # Get platform-specific configuration from settings
        platform = args.platform or "bugcrowd"
        if platform == "bugcrowd":
            bugcrowd_config = settings.bugcrowd if hasattr(settings, 'bugcrowd') else {}
            base_url = bugcrowd_config.get("base_url")
            auth_token_env = bugcrowd_config.get("auth_token_env")
            auth_token = os.environ.get(auth_token_env) if auth_token_env else None
            
            # Allow override via args
            if args.base_url:
                base_url = args.base_url
            if args.auth_token:
                auth_token = args.auth_token
                
            if not base_url:
                print_error_and_exit(
                    "Bugcrowd base_url not configured. Set in config/settings.json or use --base-url",
                    2
                )
                
        elif platform == "hackerone":
            hackerone_config = settings.hackerone if hasattr(settings, 'hackerone') else {}
            base_url = hackerone_config.get("base_url")
            username_env = hackerone_config.get("username_env")
            api_token_env = hackerone_config.get("api_token_env")
            
            # Allow override via args
            if args.base_url:
                base_url = args.base_url
                
            if not base_url:
                print_error_and_exit(
                    "HackerOne base_url not configured. Set in config/settings.json or use --base-url",
                    2
                )
        else:
            print_error_and_exit(f"Unsupported platform: {platform}", 2)
        
        # Validate max_programs if provided
        if args.max_programs is not None and args.max_programs <= 0:
            print_error_and_exit("--max must be a positive integer", 2)
        
        # Get programs directory
        programs_dir = Path(settings.data_dir) / "programs"
        
        # Import ingestion orchestrator factory
        from ingestion.ingestion_orchestrator import create_ingestion_orchestrator
        
        # Build common config
        common_config = {}
        if platform == "bugcrowd":
            bugcrowd_config = settings.bugcrowd if hasattr(settings, 'bugcrowd') else {}
            common_config = {
                "timeout": bugcrowd_config.get("timeout", 30),
                "per_page": bugcrowd_config.get("per_page", 100),
                "max_pages": bugcrowd_config.get("max_pages"),
                "max_retries": bugcrowd_config.get("max_retries", 3),
            }
        elif platform == "hackerone":
            hackerone_config = settings.hackerone if hasattr(settings, 'hackerone') else {}
            common_config = {
                "timeout": hackerone_config.get("timeout", 30),
                "per_page": hackerone_config.get("per_page", 100),
                "max_pages": hackerone_config.get("max_pages"),
                "max_retries": hackerone_config.get("max_retries", 3),
            }
            # Add request budget for HackerOne if specified
            if args.request_budget is not None:
                from ingestion.transport import RequestBudget
                common_config["request_budget"] = RequestBudget(limit=args.request_budget)
        
        # Create orchestrator
        try:
            orchestrator = create_ingestion_orchestrator(
                base_url=base_url,
                auth_token=auth_token if platform == "bugcrowd" else None,
                programs_dir=programs_dir,
                platform=platform,
                **common_config,
            )
        except ValueError as e:
            print_error_and_exit(f"Invalid ingestion configuration: {e}", 2)
        
        # Run ingestion
        try:
            summary = orchestrator.ingest_public_programs(
                max_programs=args.max_programs,
                generate_recommendation=not args.no_recommendation,
                run_analysis=not args.no_analysis,
            )
        except Exception as e:
            print_error_and_exit(f"Transport failure: {e}", 3)
        
        # Output results
        if args.json:
            # Convert summary to dict
            result = {
                "platform": platform,
                "total_fetched": summary.total_fetched,
                "total_parsed": summary.total_parsed,
                "total_normalized": summary.total_normalized,
                "total_validated": summary.total_validated,
                "total_persisted": summary.total_persisted,
                "total_workflows_created": summary.total_workflows_created,
                "errors": summary.errors,
                "ingestion_results": [],
            }
            for ir in summary.ingestion_results:
                ir_dict = {
                    "program_id": ir.program_id,
                    "success": ir.success,
                    "error": ir.error,
                }
                if ir.workflow:
                    ir_dict["workflow_id"] = ir.workflow.workflow_id
                if ir.source_metadata:
                    ir_dict["source_metadata"] = {
                        "source": ir.source_metadata.source,
                        "fetched_at": ir.source_metadata.fetched_at,
                        "request_id": ir.source_metadata.request_id,
                    }
                result["ingestion_results"].append(ir_dict)
            print_json(result)
        else:
            # Human-readable output
            print(f"=== Ingestion Summary ({platform}) ===")
            print(f"Total Fetched:      {summary.total_fetched}")
            print(f"Total Parsed:       {summary.total_parsed}")
            print(f"Total Normalized:   {summary.total_normalized}")
            print(f"Total Validated:    {summary.total_validated}")
            print(f"Total Persisted:    {summary.total_persisted}")
            print(f"Workflows Created:  {summary.total_workflows_created}")
            print(f"Errors:             {len(summary.errors)}")
            
            if summary.errors:
                print("\n--- Errors ---")
                for err in summary.errors:
                    print(f"  - {err}")
            
            print("\n--- Results ---")
            for ir in summary.ingestion_results:
                status = "OK" if ir.success else "FAILED"
                workflow_info = f" (workflow: {ir.workflow.workflow_id})" if ir.workflow else ""
                print(f"  [{status}] {ir.program_id}{workflow_info}")
                if ir.error:
                    print(f"      Error: {ir.error}")
        
        # Return non-zero if there were errors but some workflows created
        if summary.errors and summary.total_workflows_created == 0:
            return 1
        return 0
        
    except Exception as e:
        print_error_and_exit(f"Ingestion failed: {e}", 1)


def build_ingest_parser(subparsers) -> None:
    """Build the ingest command parser."""
    ingest_parser = subparsers.add_parser("ingest", help="Fetch Bugcrowd/HackerOne programs and create workflows")
    
    ingest_parser.add_argument(
        "--platform",
        choices=["bugcrowd", "hackerone"],
        default="bugcrowd",
        help="Target platform to ingest from (default: bugcrowd)"
    )
    ingest_parser.add_argument(
        "--max", "--max-programs", 
        dest="max_programs",
        type=int, 
        default=None,
        help="Maximum number of programs to process"
    )
    ingest_parser.add_argument(
        "--request-budget",
        type=int,
        default=None,
        help="Hard ceiling on total HTTP attempts (including retries) for HackerOne ingestion. "
             "Applies across both program and scope transports. Unbounded if not specified."
    )
    ingest_parser.add_argument(
        "--no-recommendation",
        action="store_true",
        help="Skip recommendation generation"
    )
    ingest_parser.add_argument(
        "--no-analysis",
        action="store_true", 
        help="Skip AI analysis"
    )
    ingest_parser.add_argument(
        "--base-url",
        help="Override API base URL"
    )
    ingest_parser.add_argument(
        "--auth-token",
        help="Override auth token for Bugcrowd (not recommended, use env var)"
    )
    ingest_parser.add_argument(
        "--json",
        action="store_true",
        help="Output as JSON"
    )
    ingest_parser.add_argument(
        "--config",
        help="Path to alternate settings file (for isolated validation runs)"
    )
    
    ingest_parser.set_defaults(func=cmd_ingest)