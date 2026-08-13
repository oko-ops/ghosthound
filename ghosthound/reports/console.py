"""Console report renderer."""

import sys
from collections import defaultdict

from ghosthound.models import SEVERITY_ORDER
from ghosthound.reports.models import GhostHoundReport

AFFECTED_PREVIEW = 10


def render(report: GhostHoundReport, summary_only: bool = False, file=None) -> None:
    """Render analysis results to stdout."""
    out = file or sys.stdout
    _render_data_summary(report, out)

    if not report.aggregated_findings:
        print("\n" + "=" * 60, file=out)
        print("Analysis Complete - No Findings", file=out)
        print("=" * 60 + "\n", file=out)
        return

    _render_risk_score(report, out)
    _render_severity_summary(report, out)
    _render_quick_wins(report, out)
    _render_attack_narrative(report, out)

    if summary_only:
        print("=" * 60 + "\n", file=out)
        return

    print("-" * 60, file=out)
    print("Detailed Findings", file=out)
    print("-" * 60 + "\n", file=out)

    for finding in report.aggregated_findings:
        print(f"[{finding.severity}] {finding.title}", file=out)
        print(f"  Category:    {finding.category}", file=out)
        print(f"  Count:       {len(finding.affected_objects) or finding.count}", file=out)
        print(f"  Risk Score:  {finding.risk_score}", file=out)
        print(f"  Description: {finding.description}", file=out)
        print(f"  Impact:      {finding.impact}", file=out)
        print(f"  Remediation: {finding.remediation}", file=out)

        if finding.affected_objects:
            count = len(finding.affected_objects)
            print(f"  Affected ({count}):", file=out)
            for obj in finding.affected_objects[:AFFECTED_PREVIEW]:
                print(f"    - {obj}", file=out)
            if count > AFFECTED_PREVIEW:
                print(f"    ... and {count - AFFECTED_PREVIEW} more", file=out)

        if finding.mitre:
            print("  MITRE ATT&CK:", file=out)
            for m in finding.mitre:
                print(f"    - {m.technique} ({m.url})", file=out)

        from ghosthound.aggregation.correlation import format_exposure_lines
        for line in format_exposure_lines(finding):
            print(f"  Exposure:    {line}", file=out)

        if finding.attack_paths:
            print("  Attack Path:", file=out)
            for path in finding.attack_paths[:3]:
                for line in path.format_chain().split("\n"):
                    print(f"    {line}", file=out)
                print(file=out)

        print(file=out)

    if report.attack_paths and not any(f.attack_paths for f in report.aggregated_findings):
        print("-" * 60, file=out)
        print("Attack Paths", file=out)
        print("-" * 60 + "\n", file=out)
        for path in report.attack_paths[:20]:
            print(f"  [{path.severity}] {path.source} -> {path.target}", file=out)
            for line in path.format_chain().split("\n"):
                print(f"    {line}", file=out)
            print(file=out)

    if report.errors:
        print("-" * 60, file=out)
        print("Analyzer Errors", file=out)
        print("-" * 60, file=out)
        for error in report.errors:
            print(f"  ! {error}", file=out)
        print(file=out)

    print("=" * 60 + "\n", file=out)


def _render_quick_wins(report: GhostHoundReport, out) -> None:
    wins = report.insights.quick_wins if report.insights else []
    if not wins:
        return
    print("=" * 60, file=out)
    print(f"Top {len(wins)} Quick Wins", file=out)
    print("=" * 60, file=out)
    for idx, win in enumerate(wins, start=1):
        print(f"  {idx}. {win.action}", file=out)
    print(file=out)


def _render_attack_narrative(report: GhostHoundReport, out) -> None:
    n = report.insights.attack_narrative if report.insights else None
    if not n:
        return
    print("=" * 60, file=out)
    print(n.title, file=out)
    print("=" * 60, file=out)
    if n.summary:
        print(f"  {n.summary}", file=out)
        print(file=out)
    for idx, step in enumerate(n.steps, start=1):
        print(f"  {idx}. {step}", file=out)
    print(file=out)
    print(f"  Likelihood: {n.likelihood}  |  Impact: {n.impact}", file=out)
    print(file=out)


def _render_data_summary(report: GhostHoundReport, out) -> None:
    ds = report.domain_summary
    print("\n" + "=" * 60, file=out)
    print("BloodHound Data Loaded Successfully", file=out)
    print("=" * 60, file=out)
    print(f"Domains:  {len(ds.domains)}", file=out)
    for name in ds.domains:
        print(f"  - {name}", file=out)
    print(file=out)
    print(f"Total Users:     {ds.total_users}", file=out)
    print(f"Total Computers: {ds.total_computers}", file=out)
    print(f"Total Groups:    {ds.total_groups}", file=out)
    print("=" * 60 + "\n", file=out)


def _render_risk_score(report: GhostHoundReport, out) -> None:
    risk = report.risk
    print("=" * 60, file=out)
    print("GhostHound Risk Score", file=out)
    print("=" * 60, file=out)
    print(f"Score:      {risk.score_display}", file=out)
    print(f"Risk Level: {risk.level}", file=out)
    print(file=out)
    if risk.factors:
        print("Risk Factors:", file=out)
        for factor in risk.factors:
            print(f"  +{factor.score} {factor.name}", file=out)
        print(file=out)
    print("Severity Groups:", file=out)
    for severity in sorted(risk.breakdown.keys(), key=lambda s: SEVERITY_ORDER.get(s, 99)):
        print(f"  {severity}: {risk.breakdown[severity]}", file=out)
    print("=" * 60 + "\n", file=out)


def _render_severity_summary(report: GhostHoundReport, out) -> None:
    total = sum(len(f.affected_objects) or f.count for f in report.aggregated_findings)
    print("=" * 60, file=out)
    print(f"Security Findings ({total} affected objects, {len(report.aggregated_findings)} groups)", file=out)
    print("=" * 60 + "\n", file=out)

    by_severity: dict = defaultdict(list)
    for finding in report.aggregated_findings:
        by_severity[finding.severity.upper()].append(finding)

    for severity in sorted(by_severity.keys(), key=lambda s: SEVERITY_ORDER.get(s, 99)):
        print(f"{severity}:", file=out)
        for finding in by_severity[severity]:
            count = len(finding.affected_objects) or finding.count
            suffix = f" ({count})" if count > 1 else ""
            print(f"  - {finding.title}{suffix}", file=out)
        print(file=out)
