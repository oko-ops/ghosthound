#!/usr/bin/env python3
"""
GhostHound - Lightweight Active Directory Attack Surface Analyzer

Main entry point for the CLI.
"""

import argparse
import sys
from pathlib import Path

from ghosthound.pipeline import run_pipeline
from ghosthound.reports import console, json_report, html_report, pdf_report, pdf_text_report
from ghosthound.cli.progress import ProgressReporter


def command_analyze(args) -> int:
    """Execute the analyze command."""
    try:
        progress = ProgressReporter(enabled=not getattr(args, "quiet", False))
        progress.banner()

        report = run_pipeline(args.input, progress=progress)
        fmt = getattr(args, "format", "console") or "console"

        if fmt == "json":
            if not args.quiet:
                progress.phase("Writing JSON report")
            output = json_report.render(report)
            out_path = args.output
            if out_path:
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(output)
                print(f"JSON report written to {out_path}")
            else:
                print(output)
        elif fmt == "html":
            if not args.quiet:
                progress.phase("Generating HTML dashboard")
            out_path = args.output or "ghosthound_report.html"
            html_report.write(report, out_path)
            print(f"HTML report written to {out_path}")
            if args.summary:
                console.render(report, summary_only=True)
        elif fmt == "pdf":
            out_path = args.output or "ghosthound_report.pdf"
            pdf_style = getattr(args, "pdf_style", "full") or "full"
            if not args.quiet:
                if pdf_style == "text":
                    progress.phase("Generating text PDF summary")
                else:
                    progress.phase("Generating full PDF (HTML print via Chromium)")
            if pdf_style == "text":
                pdf_text_report.write(report, out_path)
            else:
                pdf_report.write(report, out_path)
            print(f"PDF report written to {out_path}")
            if args.summary:
                console.render(report, summary_only=True)
        else:
            if not args.quiet:
                progress.phase("Rendering console report")
            console.render(report, summary_only=args.summary)

        return 0
    except ImportError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Error: Failed to analyze BloodHound data: {e}", file=sys.stderr)
        return 1


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="GhostHound - Lightweight Active Directory Attack Surface Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  ghosthound analyze input/
  ghosthound analyze input/ --summary
  ghosthound analyze input/ --format json
  ghosthound analyze input/ --format html
  ghosthound analyze input/ --format html --output report.html
  ghosthound analyze input/ --format pdf
  ghosthound analyze input/ --format pdf --pdf-style text -o summary.pdf
  ghosthound analyze input/ --format pdf -o report.pdf
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze BloodHound data",
    )
    analyze_parser.add_argument(
        "input",
        help="Path to BloodHound ZIP file or directory containing JSON files",
    )
    analyze_parser.add_argument(
        "--format",
        choices=["console", "json", "html", "pdf"],
        default="console",
        help="Output format (default: console)",
    )
    analyze_parser.add_argument(
        "--summary",
        action="store_true",
        help="Show summary and risk score only (no detailed findings)",
    )
    analyze_parser.add_argument(
        "--output",
        "-o",
        help="Output file path (for json/html/pdf formats)",
    )
    analyze_parser.add_argument(
        "--pdf-style",
        choices=["full", "text"],
        default="full",
        help="PDF style: full HTML print via Chromium (default) or text summary",
    )
    analyze_parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Suppress progress messages during analysis",
    )
    analyze_parser.set_defaults(func=command_analyze)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
