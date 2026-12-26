"""BugBounty-Hunter CLI Main Entrypoint.

Minimal production CLI for human-controlled vulnerability research workflows.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from bugbounty import __version__
from bugbounty.cli.commands import (
    build_workflow_parser, build_ingest_parser, build_campaign_parser,
    build_gui_parser, build_research_parser, build_model_parser)
from bugbounty.cli.utils import print_error_and_exit


def build_parser() -> argparse.ArgumentParser:
    """Build the main argument parser."""
    parser = argparse.ArgumentParser(
        prog="bbh",
        description="BugBounty-Hunter: Human-controlled vulnerability research CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  workflow list      List all workflows
  workflow show      Show workflow details
  workflow brief     Show researcher brief for decision support
  workflow tasks     List research tasks for a workflow
  workflow evidence  Show evidence for a workflow
  workflow approve   Approve a research task
  workflow reject    Reject a research task
  workflow authorize Authorize an approved research task
  workflow hunt      Plan and present the existing human-gated hunting flow
  campaign list      List all campaigns
  campaign show      Show campaign state, target, approval and authorization
  campaign start     Create a campaign for a persisted program
  campaign run       Run the complete research workflow for a program
  campaign discover  Discover concrete in-scope targets (offline)
  campaign targets   Rank discovered targets deterministically
  campaign select    Apply the deterministic target selection rule
  campaign plan      Build the offline campaign plan
  campaign approval  Prepare an approval request, or record a reference
  campaign authorization  Prepare the authorization requirement
  campaign envelope  Show or receive an authorization envelope
  campaign execute   Attempt execution only if every gate permits it
  campaign pause     Pause the campaign
  campaign resume    Resume a paused campaign
  campaign close     Close the campaign
  campaign replay    Verify and replay the campaign
  campaign audit     Export the deterministic audit trail
  campaign export    Export the audit trail to a file
  campaign dashboard Render a read-only operator view
  research boundary  Derive evidence-bound research requirements (offline)
  ingest             Fetch Bugcrowd programs and create workflows

Examples:
  bbh workflow list
  bbh workflow list --program-id abc123 --state awaiting_approval
  bbh workflow show wf-abc123
  bbh workflow brief wf-abc123
  bbh workflow tasks wf-abc123 --status proposed
  bbh workflow evidence wf-abc123
  bbh workflow approve wf-abc123 task-xyz --reviewer alice --rationale "In scope"
  bbh workflow reject wf-abc123 task-xyz --reviewer bob --rationale "Out of scope"
  bbh workflow authorize wf-abc123
  bbh workflow hunt wf-abc123 --target https://in-scope.example/
  bbh campaign list --json
  bbh campaign start 264
  bbh campaign discover camp-9400432536028194
  bbh campaign targets camp-9400432536028194
  bbh campaign show camp-9400432536028194 --json
  bbh campaign audit camp-9400432536028194 --out audit.json
  bbh research boundary --snapshot-root data/snapshots --observed-link-root data/observed-links \\
      --operation-id op-1 --program-id 69982 --platform hackerone \\
      --snapshot-id <snapshot> --scope-fingerprint <fingerprint> \\
      --source-result-id <result> --source-result-digest <digest> --source-url <url>
  bbh ingest --max 10
"""
    )
    parser.add_argument("--version", action="version",
                        version="BugBounty-Hunter %s" % __version__)

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Register workflow commands
    build_workflow_parser(subparsers)

    # Register ingest command
    build_ingest_parser(subparsers)

    # Register campaign command group
    build_campaign_parser(subparsers)

    # Register the operator GUI
    build_gui_parser(subparsers)

    # Register the offline, evidence-bound research surfaces
    build_research_parser(subparsers)

    # Register the model-provider surfaces (benchmark + status)
    build_model_parser(subparsers)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return args.func(args)
    except AttributeError:
        parser.print_help()
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        return 130
    except SystemExit as e:
        return e.code
    except Exception as e:
        print_error_and_exit(f"Unexpected error: {e}", 1)


if __name__ == "__main__":
    sys.exit(main())
