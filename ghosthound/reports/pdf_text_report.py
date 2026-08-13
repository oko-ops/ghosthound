"""Text-based executive summary PDF report (fpdf2)."""

from ghosthound import __version__
from ghosthound.models import SEVERITY_ORDER
from ghosthound.aggregation.correlation import format_exposure_lines
from ghosthound.reports.models import GhostHoundReport

DEFAULT_OUTPUT = "ghosthound_report.pdf"


def write(report: GhostHoundReport, output_path: str = DEFAULT_OUTPUT) -> str:
    """Write a text-only summary PDF."""
    try:
        from fpdf import FPDF
    except ImportError as exc:
        raise ImportError(
            "Text PDF export requires fpdf2.\n\n"
            "Install: pip install fpdf2\n"
            "Or: pip install ghosthound[pdf-text]"
        ) from exc

    pdf = _build_pdf(report, FPDF)
    pdf.output(output_path)
    return output_path


def _build_pdf(report: GhostHoundReport, fpdf_cls):
    pdf = fpdf_cls()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    insights = report.insights
    ds = report.domain_summary
    risk = report.risk
    generated = insights.collection.generated_at if insights else ""

    _heading(pdf, "GhostHound Security Summary")
    _meta_line(pdf, f"Version {__version__}  |  Generated {generated}")
    pdf.ln(4)

    domain = insights.executive.domain if insights else (ds.domains[0] if ds.domains else "N/A")
    _section(pdf, "Domain")
    _bullet(pdf, f"Domain: {domain}")
    _bullet(pdf, f"Users: {ds.total_users:,}  |  Computers: {ds.total_computers:,}  |  Groups: {ds.total_groups:,}")
    if insights:
        _bullet(pdf, f"Source: {insights.collection.source}  |  Objects: {insights.collection.object_count:,}")

    _section(pdf, "Executive Summary")
    if insights:
        _bullet(pdf, f"Security Posture: {insights.executive.posture}")
        _line(pdf, "The environment contains:")
        for item in insights.executive.bullets:
            _bullet(pdf, item, indent=8)
        _line(pdf, f"Primary Risk: {insights.executive.primary_risk}")

    if insights and insights.quick_wins:
        _section(pdf, f"Top {len(insights.quick_wins)} Quick Wins")
        for idx, win in enumerate(insights.quick_wins, start=1):
            _bullet(pdf, f"{idx}. {win.action}", indent=4)

    if insights and insights.attack_narrative:
        n = insights.attack_narrative
        _section(pdf, n.title)
        for idx, step in enumerate(n.steps, start=1):
            _bullet(pdf, f"{idx}. {step}", indent=4)
        _bullet(pdf, f"Likelihood: {n.likelihood}  |  Impact: {n.impact}", indent=4)

    _section(pdf, "Risk Score")
    _bullet(pdf, f"Score: {risk.score}/{risk.max_score}")
    _bullet(pdf, f"Risk Level: {risk.level}")
    if risk.factors:
        _line(pdf, "Risk Factors:")
        for factor in risk.factors:
            _bullet(pdf, f"+{factor.score} {factor.name}", indent=8)

    if insights and insights.attack_surface:
        _section(pdf, "Attack Surface")
        for metric in insights.attack_surface:
            _bullet(pdf, f"{metric.label}: {metric.value:,}")

    _section(pdf, "Top Findings")
    top = sorted(
        report.aggregated_findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity.upper(), 99),
            -(f.exposure.privileged if f.exposure else 0),
            -(len(f.affected_objects) or f.count),
        ),
    )[:15]
    for finding in top:
        count = len(finding.affected_objects) or finding.count
        line = f"[{finding.severity}] {finding.title} - {count} affected"
        _bullet(pdf, line, indent=4)
        for exp_line in format_exposure_lines(finding):
            _bullet(pdf, exp_line, indent=12)

    if insights and insights.privileged_accounts:
        _section(pdf, f"Privileged Accounts ({len(insights.privileged_accounts)})")
        for profile in insights.privileged_accounts[:12]:
            groups = ", ".join(profile.groups) if profile.groups else "Privileged member"
            findings = "; ".join(profile.findings[:4])
            _bullet(pdf, f"{profile.display_name} [{profile.severity}] - {groups}", indent=4)
            if findings:
                _bullet(pdf, f"Findings: {findings}", indent=12)
        if len(insights.privileged_accounts) > 12:
            _bullet(pdf, f"... and {len(insights.privileged_accounts) - 12} more", indent=4)

    if insights and insights.mitre_matrix:
        _section(pdf, "MITRE ATT&CK Summary")
        _line(pdf, "Technique                          Count   Severity")
        _line(pdf, "-" * 52)
        for row in insights.mitre_matrix[:10]:
            name = f"{row.name} ({row.technique})"[:34]
            _line(pdf, f"{name:<34} {row.count:>5}   {row.severity}")

    path_count = len(report.attack_paths)
    if path_count:
        _section(pdf, "Attack Paths Summary")
        _bullet(pdf, f"Total identified paths: {path_count}")
        by_sev = {}
        for path in report.attack_paths:
            sev = path.severity.upper()
            by_sev[sev] = by_sev.get(sev, 0) + 1
        for sev in sorted(by_sev.keys(), key=lambda s: SEVERITY_ORDER.get(s, 99)):
            _bullet(pdf, f"{sev}: {by_sev[sev]}", indent=8)

    if report.errors:
        _section(pdf, "Analyzer Errors")
        for err in report.errors:
            _bullet(pdf, err)

    pdf.ln(6)
    _meta_line(pdf, "GhostHound - Active Directory Attack Surface Intelligence Engine")

    return pdf


def _sanitize(text: str) -> str:
    return (
        str(text)
        .replace("\u2014", "-")
        .replace("\u2013", "-")
        .replace("\u2192", "->")
        .replace("\u2022", "-")
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )


def _heading(pdf, text: str) -> None:
    pdf.set_font("Helvetica", "B", 16)
    pdf.multi_cell(0, 9, _sanitize(text))
    pdf.ln(2)


def _section(pdf, text: str) -> None:
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 12)
    pdf.multi_cell(0, 7, _sanitize(text))
    pdf.ln(1)


def _line(pdf, text: str) -> None:
    pdf.set_font("Helvetica", "", 10)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(0, 5, _sanitize(text))


def _meta_line(pdf, text: str) -> None:
    pdf.set_font("Helvetica", "I", 9)
    pdf.multi_cell(0, 5, _sanitize(text))


def _bullet(pdf, text: str, indent: int = 0) -> None:
    pdf.set_font("Helvetica", "", 10)
    pdf.set_x(pdf.l_margin + indent)
    pdf.multi_cell(0, 5, _sanitize(f"- {text}"))
