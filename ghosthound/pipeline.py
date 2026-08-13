"""Analysis pipeline — parse, analyze, aggregate, score."""

from typing import Dict, Optional

from ghosthound.parsers import BloodHoundParser
from ghosthound.analyzers import AnalyzerManager, AnalysisContext
from ghosthound.aggregation import FindingAggregator, FindingCorrelator
from ghosthound.scoring import RiskScoreEngine
from ghosthound.reports.models import DomainSummary, GhostHoundReport
from ghosthound.reports.insights import InsightsBuilder
from ghosthound.reports.graph_data import build_principal_index
from ghosthound.cli.progress import ProgressReporter
from ghosthound.models import RelationshipType


def build_domain_summary(domains: Dict) -> DomainSummary:
    total_users = 0
    total_computers = 0
    total_groups = 0
    for domain in domains.values():
        total_users += len(domain.users)
        total_computers += len(domain.computers)
        total_groups += len(domain.groups)
    return DomainSummary(
        domains=sorted(domains.keys()),
        total_users=total_users,
        total_computers=total_computers,
        total_groups=total_groups,
    )


def run_pipeline(
    input_path: str,
    progress: Optional[ProgressReporter] = None,
) -> GhostHoundReport:
    """Execute the full GhostHound analysis pipeline."""
    prog = progress or ProgressReporter(enabled=False)

    prog.phase("Loading BloodHound data")
    prog.step(f"Reading from {input_path}")
    parser = BloodHoundParser()
    domains = parser.load(input_path)

    summary = build_domain_summary(domains)
    prog.step(
        f"Parsed {summary.total_users:,} users, "
        f"{summary.total_computers:,} computers, "
        f"{summary.total_groups:,} groups "
        f"({len(summary.domains)} domain(s))"
    )

    acl_count = sum(
        1 for r in parser.relationships
        if r.relationship_type in {
            RelationshipType.GENERIC_ALL,
            RelationshipType.GENERIC_WRITE,
            RelationshipType.FORCE_CHANGE_PASSWORD,
            RelationshipType.ADD_MEMBER,
            RelationshipType.ALL_EXTENDED_RIGHTS,
        }
    )
    prog.step(
        f"Built {len(parser.relationships):,} relationships"
        + (f" ({acl_count:,} ACL edges)" if acl_count else "")
    )

    context = AnalysisContext.from_domains(domains, parser.relationships)

    prog.phase("Running security analyzers")
    raw_report = AnalyzerManager.with_defaults().run(context, progress=prog)
    prog.step(f"Completed {raw_report.analyzer_count} analyzers - {raw_report.finding_count:,} findings")

    prog.phase("Aggregating & correlating findings")
    aggregated = FindingAggregator().aggregate(raw_report.findings)
    FindingCorrelator(context).enrich(aggregated, raw_report.findings)
    prog.step(f"Grouped into {len(aggregated)} finding categories")

    attack_paths = []
    for finding in raw_report.findings:
        if finding.attack_path:
            attack_paths.append(finding.attack_path)

    prog.phase("Scoring domain risk")
    scorer = RiskScoreEngine(context)
    risk = scorer.assess(aggregated, raw_report.findings, attack_paths)
    prog.step(f"Risk score: {risk.score_display} ({risk.level})")

    prog.phase("Building report insights")
    report = GhostHoundReport(
        domain_summary=summary,
        raw_report=raw_report,
        aggregated_findings=aggregated,
        risk=risk,
        attack_paths=attack_paths,
        relationships=list(parser.relationships),
        principal_index=build_principal_index(context),
    )
    report.insights = InsightsBuilder(context).build(report)
    if report.insights and report.insights.quick_wins:
        prog.step(f"Generated {len(report.insights.quick_wins)} quick wins")

    prog.done()
    return report
